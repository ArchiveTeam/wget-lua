/* Send and receive DNS queries with DoH and DoT.
   Copyright (C) 1996-2012, 2015, 2018-2022 Free Software Foundation,
   Inc.

This file is part of GNU Wget.

GNU Wget is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3 of the License, or
 (at your option) any later version.

GNU Wget is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Wget.  If not, see <http://www.gnu.org/licenses/>.

Additional permission under GNU GPL version 3 section 7

If you modify this program, or any covered work, by linking or
combining it with the OpenSSL project's OpenSSL library (or a
modified version of that library), containing parts covered by the
terms of the OpenSSL or SSLeay licenses, the Free Software Foundation
grants you additional permission to convey the resulting work.
Corresponding Source for a non-source form of such a combination
shall include the source code for the parts of OpenSSL used as well
as that of the covered work.  */

#include "wget.h"

#ifdef HAVE_LIBCARES

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c-strcase.h"
#include "connect.h"
#include "dns.h"
#include "http.h"
#include "retr.h"
#ifdef HAVE_SSL
# include "ssl.h"
#endif
#include "url.h"
#include "utils.h"
#include "warc.h"

#define DNS_MESSAGE_MAX_SIZE UINT16_MAX

/* Parse a DoT tls:// URI. By default port 853 is used. */
bool
dot_dns_server_parse (const char *dns_server, char **host, int *port)
{
  const char *authority = dns_server + 6;
  const char *authority_end = authority + strcspn (authority, "/?#@");
  const char *host_start;
  const char *host_end;
  const char *port_start = NULL;

  *host = NULL;
  *port = 853;

  if (authority_end == authority
      || (*authority_end && strcmp (authority_end, "/") != 0))
    return false;

  /* Parse the host and optional port. */
  if (*authority == '[')
    {
      const char *close = memchr (authority + 1, ']', authority_end - authority - 1);
      if (close == NULL)
        return false;

      host_start = authority + 1;
      host_end = close;
      if (close + 1 < authority_end)
        {
          if (close[1] != ':')
            return false;
          port_start = close + 2;
        }
    }
  else
    {
      const char *colon = memchr (authority, ':', authority_end - authority);
      host_start = authority;
      host_end = colon != NULL ? colon : authority_end;
      if (colon != NULL)
        port_start = colon + 1;
    }
  if (host_start == host_end)
    return false;

  /* Parse the port, if given. */
  if (port_start != NULL && port_start < authority_end)
    {
      char *port_end;
      wgint port_value = str_to_wgint (port_start, &port_end, 10);
      if (port_end != authority_end || port_value < 0 || port_value > 65535)
        return false;
      *port = (int) port_value;
    }

  *host = strdupdelim (host_start, host_end);
  return true;
}

int
secure_dns_connect (const ip_address *ip, int port, const ip_address *bind_ip,
                    const char *tls_host)
{
  int sock = connect_to_ip_bound (ip, port, NULL, bind_ip);
  if (sock < 0 || tls_host == NULL)
    return sock;

#ifdef HAVE_SSL
  /* For DNS, the TLS impersonate option is not applied, and the
     regular --no-check-certificate option is temporarily replaced
     with --no-dns-check-certificate. */
  char *saved_tls_impersonate = opt.tls_impersonate;
  int saved_check_cert = opt.check_cert;
  opt.tls_impersonate = NULL;
  opt.check_cert = opt.dns_check_cert;
  bool connected = ssl_init ()
    && ssl_connect_wget (sock, tls_host, NULL)
    && ssl_check_certificate (sock, tls_host, true);
  opt.tls_impersonate = saved_tls_impersonate;
  opt.check_cert = saved_check_cert;
  if (connected)
    return sock;
#endif

  fd_close (sock);
  return -1;
}

/* Send the `query` containing raw DNS request bytes. First pack it into the
   right protocol for DoH or DoT. This may be:
    - DoT: two length bytes are prepended to the DNS request bytes,
    - DoH GET: the DNS request bytes are added as `dns` URL parameter in base64
        form, and HTTP headers are prepared and sent out,
    - DoH POST: the DNS request bytes have HTTP headers prepended to them and
        are sent out as POST request.
   For DoH, the request URL is stored in the warc context, while for DoT it is
   constructed later as dns:// URI. */
bool
secure_dns_send_query (int sock, const struct url *u,
                       const unsigned char *query, size_t query_length,
                       struct dns_warc_context *warc)
{
  FILE *warc_tmp = NULL;
  double timeout = opt.dns_timeout ? opt.dns_timeout : -1;
  bool ret = false;

  if (query_length > DNS_MESSAGE_MAX_SIZE)
    return false;

  if (u == NULL)
    {
      /* The DoT stream has a length prefix. */
      unsigned short dot_prefix = htons ((unsigned short) query_length);
      size_t frame_length = sizeof (dot_prefix) + query_length;
      char *frame = xmalloc (frame_length);

      /* Join the length prefix bytes and the query to send together. */
      memcpy (frame, &dot_prefix, sizeof (dot_prefix));
      memcpy (frame + sizeof (dot_prefix), query, query_length);
      int written = fd_write (sock, frame, frame_length, timeout);
      xfree (frame);

      return written > 0;
    }
  else
    {
      char *request_arg;
      char *request_url = NULL;
      bool do_get = c_strcasecmp (opt.doh_method, "GET") == 0;

      if (warc != NULL)
        {
          warc_tmp = warc_tempfile ();
          if (warc_tmp == NULL)
            goto out;
          request_url = url_string (u, URL_AUTH_SHOW);
        }

      if (do_get)
        {
          /* Encode the data as base64, '+' and '/' replaced by '-' and '_' to
             be URL safe. The base64 data is added to the URL as `dns`
             parameter. */
          char *encoded_query;
          char *path = url_full_path (u);
          size_t encoded_length = BASE64_LENGTH (query_length);

          encoded_query = xmalloc (encoded_length + 1);
          encoded_length = wget_base64_encode (query, query_length, encoded_query);
          for (size_t i = 0; i < encoded_length; i++)
            {
              if (encoded_query[i] == '+')
                encoded_query[i] = '-';
              else if (encoded_query[i] == '/')
                encoded_query[i] = '_';
            }
          while (encoded_length > 0 && encoded_query[encoded_length - 1] == '=')
            {
              encoded_length--;
              encoded_query[encoded_length] = '\0';
            }

          const char *sep = strchr (path, '?') ? "&" : "?";
          if (request_url != NULL)
            {
              char *old_request_url = request_url;

              request_url = aprintf ("%s%sdns=%s", old_request_url, sep, encoded_query);
              xfree (old_request_url);
            }
          request_arg = aprintf ("%s%sdns=%s", path, sep, encoded_query);
          xfree (encoded_query);
          xfree (path);
        }
      else
        request_arg = url_full_path (u);

      /* Create the request, set headers with keeping transfer method for DNS data
         in mind, and set DoH user headers. */
      struct request *req = request_new (opt.doh_method, request_arg);
      request_set_header (req, "Host", http_format_host_header (u), rel_value);
      request_set_header (req, "Accept", "application/dns-message", rel_none);
      request_set_header (req, "Accept-Encoding", "identity", rel_none);
      request_set_header (req, "Connection",
                          opt.doh_keep_alive ? "Keep-Alive" : "Close", rel_none);

      if (!do_get)
        {
          request_set_header (req, "Content-Type", "application/dns-message", rel_none);
          request_set_header (req, "Content-Length",
                              number_to_static_string ((wgint) query_length), rel_none);
        }

      for (int i = 0; opt.doh_headers && opt.doh_headers[i]; i++)
        request_set_user_header (req, opt.doh_headers[i]);

      int header_length = request_send (req, sock, query, do_get ? 0 : query_length,
                                        warc_tmp, NULL);
      if (header_length <= 0)
        goto doh_out;

      if (warc_tmp != NULL)
        {
          warc->request.payload_offset = do_get ? -1 : header_length;
          warc->request.tmp = warc_tmp;
          warc->request.url = request_url;
          request_url = NULL;
          warc_tmp = NULL;
        }

      ret = true;
doh_out:
      request_free (&req);
      xfree (request_url);
    }

out:
  if (warc && !ret && (!warc_tmp || ferror (warc_tmp)))
    warc->failed = true;
  if (warc_tmp != NULL)
    fclose (warc_tmp);
  return ret;
}

static bool
fd_read_exact (int fd, char *buf, int count, double timeout)
{
  int total = 0;

  while (total < count)
    {
      int res = fd_read (fd, buf + total, count - total, timeout);
      if (res <= 0)
        return false;
      total += res;
    }

  return true;
}

struct doh_body
{
  char *dns;
  size_t length;
  FILE *warc_tmp;
  struct sha1_ctx digest;
};

/* Read a certain number of bytes into body->dns, while writing the entire
   response to WARC. */
static bool
doh_read_data (int sock, wgint count, double timeout, struct doh_body *body)
{
  char buf[DNS_MESSAGE_MAX_SIZE];

  if (!body->warc_tmp && count > DNS_MESSAGE_MAX_SIZE - (wgint) body->length)
    return false;

  while (count != 0)
    {
      int size = sizeof (buf);
      /* Count is negative if not known, then read to the end. */
      if (count > 0)
        size = MIN (count, size);

      int n = fd_read (sock, buf, size, timeout);
      if (n < 0)
        return false;
      if (n == 0)
        return count < 0;

      if (body->dns)
        {
          /* If the DNS max size is not reached yet, write to body->dns... */
          if (body->length + n <= DNS_MESSAGE_MAX_SIZE)
            {
              memcpy (body->dns + body->length, buf, n);
              body->length += n;
            }
          /* ... else, check to continue when writing entire response to WARC. */
          else
            {
              xfree (body->dns);
              body->length = 0;
              if (!body->warc_tmp)
                return false;
            }
        }

      if (body->warc_tmp)
        {
          if (fwrite (buf, 1, n, body->warc_tmp) != (size_t) n)
            return false;
          sha1_process_bytes (buf, n, &body->digest);
        }

      if (count > 0)
        count -= n;
    }
  return true;
}

/* Read a chunked transfer-encoded response. The raw response is written to
   WARC (if wanted), while the payload is kept in body->dns up to the max
   DNS size. */
static bool
doh_read_chunked (int sock, double timeout, struct doh_body *body)
{
  FILE *f = body->warc_tmp;
  bool reading_trailers = false;

  for (;;)
    {
      char *line = fd_read_line (sock);
      if (!line)
        return false;

      size_t len = strlen (line);
      if (len < 2
          || memcmp (line + len - 2, "\r\n", 2) != 0
          || (f && fwrite (line, 1, len, f) != len))
        {
          xfree (line);
          return false;
        }

      /* Read remaining trailing lines. */
      if (reading_trailers)
        {
          bool empty_line = strcmp (line, "\r\n") == 0;
          xfree (line);
          if (empty_line)
            return true;
          continue;
        }

      wgint size = strtol (line, NULL, 16);
      xfree (line);

      if (size < 0)
        return false;
      if (size == 0)
        {
          reading_trailers = true;
          continue;
        }
      if (!doh_read_data (sock, size, timeout, body))
        return false;

      char crlf[2];
      if (!fd_read_exact (sock, crlf, 2, timeout)
          || memcmp (crlf, "\r\n", 2) != 0
          || (f && fwrite (crlf, 1, 2, f) != 2))
        return false;
    }
}

bool
secure_dns_read_response (const struct url *u, int sock, int *status_code,
                          const char **http_protocol, char **content_type,
                          char **response_body, wgint *response_length,
                          bool *connection_close, struct dns_warc_context *warc)
{
  double timeout = opt.dns_timeout ? opt.dns_timeout : -1;

  *status_code = -1;
  *content_type = NULL;
  *response_body = NULL;
  *response_length = 0;
  *connection_close = false;

  if (u == NULL)
    {
      unsigned short length_buf;
      size_t dns_length;

      /* Read the two length bytes, calculate length from them... */
      if (!fd_read_exact (sock, (char *) &length_buf,
                          sizeof (length_buf), timeout))
        return false;

      dns_length = ntohs (length_buf);
      if (dns_length == 0)
        return false;

      /* ... and use that to read DNS response data. */
      *response_body = xmalloc (dns_length + 1);
      if (!fd_read_exact (sock, *response_body, dns_length, timeout))
        {
          xfree (*response_body);
          return false;
        }

      (*response_body)[dns_length] = '\0';
      *response_length = dns_length;
      /* There is no status code for DoT, set to 200 for later handling. */
      *status_code = 200;
      return true;
    }
  else
    {
      struct response *resp = NULL;
      struct doh_body body = {0};
      const char *start, *end;
      wgint content_length = -1;
      bool chunked = false;
      bool encoded = false;
      bool ret = false;

      char *head = read_http_response_head (sock);
      if (!head || !*head)
        goto doh_out;

      /* Save headers to WARC. */
      if (warc)
        {
          size_t len = strlen (head);
          body.warc_tmp = warc_tempfile ();
          if (!body.warc_tmp)
            {
              warc->failed = true;
              goto doh_out;
            }
          if (fwrite (head, 1, len, body.warc_tmp) != len)
            goto doh_out;
          warc->response.payload_offset = len;
          sha1_init_ctx (&body.digest);
        }

      resp = resp_new (head);
      *status_code = resp_status (resp, NULL, http_protocol);
      if (*status_code != 200)
        {
          /* Continue reading non-200 responses for WARCs. */
          ret = *status_code >= 100;
          if (!ret || !warc)
            goto doh_out;
        }

      bool no_body = *status_code < 200 || *status_code == 204 || *status_code == 304;
      if (no_body)
        content_length = 0;
      else if (resp_header_locate (resp, "Content-Length", 0, &start, &end) >= 0)
        {
          char *tail;
          if (start == end || !c_isdigit (*start))
            goto doh_out;
          errno = 0;
          content_length = str_to_wgint (start, &tail, 10);
          if (errno == ERANGE || tail != end)
            goto doh_out;
        }

      if (!no_body && resp_header_locate (resp, "Transfer-Encoding", 0, &start, &end) >= 0)
        {
          if (content_length >= 0 || !BOUNDED_EQUAL_NO_CASE (start, end, "chunked"))
            goto doh_out;
          chunked = true;
        }

      if (resp_header_locate (resp, "Content-Encoding", 0, &start, &end) >= 0)
        encoded = !BOUNDED_EQUAL_NO_CASE (start, end, "identity");

      *content_type = resp_header_strdup (resp, "Content-Type");
      start = *content_type ? *content_type : "";
      end = start + strcspn (start, ";");
      while (end > start && c_isblank (end[-1]))
        end--;
      if (*status_code == 200
          && BOUNDED_EQUAL_NO_CASE (start, end, "application/dns-message")
          && !encoded && content_length <= DNS_MESSAGE_MAX_SIZE)
        body.dns = xmalloc (DNS_MESSAGE_MAX_SIZE + 1);
      else if (!warc)
        {
          /* Not a usable DoH answer. */
          ret = true;
          goto doh_out;
        }

      if (!chunked && content_length < 0)
        *connection_close = true;
      else if (resp_header_locate (resp, "Connection", 0, &start, &end) >= 0)
        *connection_close = !BOUNDED_EQUAL_NO_CASE (start, end, "keep-alive");
      else
        *connection_close = strcmp (*http_protocol, "http/1.1") != 0;

      if (chunked)
        {
          if (!doh_read_chunked (sock, timeout, &body))
            goto doh_out;
        }
      else if (!doh_read_data (sock, content_length, timeout, &body))
        goto doh_out;

      if (warc)
        {
          sha1_finish_ctx (&body.digest, warc->response.payload_digest);
          warc->response.encoded = encoded;
          warc->response.tmp = body.warc_tmp;
          body.warc_tmp = NULL;
        }

      if (body.dns)
        body.dns[body.length] = '\0';
      *response_body = body.dns;
      *response_length = body.length;
      ret = true;

doh_out:
      if (body.warc_tmp)
        {
          if (ferror (body.warc_tmp))
            warc->failed = true;
          fclose (body.warc_tmp);
        }
      if (!ret)
        {
          xfree (body.dns);
          xfree (*content_type);
          *status_code = -1;
        }
      resp_free (&resp);
      xfree (head);
      return ret;
    }
}

#endif /* HAVE_LIBCARES */

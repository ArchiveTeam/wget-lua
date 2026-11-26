/* Copyright (C) 1996-2012, 2015, 2018-2022 Free Software Foundation,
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

#ifndef DNS_H
#define DNS_H

#include "wget.h"

#ifdef HAVE_LIBCARES
#include <ares.h>
#include <sha1.h>

#include "host.h"

enum dns_transport
{
  DNS_RAW,
  DNS_DOH,
  DNS_DOT
};

struct dns_warc_context
{
  bool failed;
  char timestamp_str[21];
  struct dns_timing {
    time_t sent;
    time_t received;
    struct ptimer *timer;
  } timing;
  char request_uuid[48];
  enum dns_transport transport;
  const ip_address *ip;
  const char *resolver_record_id;
  const struct url *doh_url;
  struct {
    const char *host;
    int port;
  } authority;
  const char *protocol[3];
  const char *cipher_name;
  struct {
    FILE *tmp;
    off_t payload_offset;
    char *url;
  } request;
  struct {
    FILE *tmp;
    off_t payload_offset;
    char payload_digest[SHA1_DIGEST_SIZE];
    bool encoded;
  } response;
};

/* Host and OPT data is parsed out, RDATA and trailing point to the original
   bytes. */
struct dns_message
{
  ares_dns_record_t *record;
  const char *host;
  int family;
  struct address_list *al;
  const unsigned char *wire;
  size_t length;
  const unsigned char *trailing_data;
  size_t trailing_length;
  int id;
  ares_dns_opcode_t opcode;
  ares_dns_rcode_t rcode;
  bool retry_without_edns;
  int flags;
  unsigned short raw_flags;
  ares_dns_class_t query_class;
  int query_count;
  int answer_count;
  int authority_count;
  int additional_count;
  struct dns_text_record *text_records;
  int text_record_count;
  struct dns_opt_record {
    const ares_dns_rr_t *record;
    int udp_payload_size;
    int extended_rcode;
    int version;
    int flags;
  } opt;
};

bool dns_init_request_options (int *channel_flags);
void dns_request_options_cleanup (void);
void dns_set_query_callbacks (ares_channel_t *channel);
int dns_create_query (const char *host, int family, unsigned short id, bool edns,
                      unsigned char **buf, size_t *buf_len);
bool dns_parse_matching_reply (const unsigned char *request, size_t request_length,
                               const unsigned char *response, size_t response_length,
                               struct dns_message *reply);
void dns_message_release (struct dns_message *reply);
bool warc_write_dns_request (struct dns_warc_context *warc, const unsigned char *request,
                             size_t length);
bool warc_write_dns_reply (struct dns_message *reply, struct dns_warc_context *warc,
                           const unsigned char *request, size_t request_length,
                           const char *content_type, int status_code, char *source_id);

bool dot_dns_server_parse (const char *dns_server, char **host, int *port);
int secure_dns_connect (const ip_address *ip, int port, const ip_address *bind_ip,
                        const char *tls_host);
bool secure_dns_send_query (int sock, const struct url *u,
                            const unsigned char *query, size_t query_length,
                            struct dns_warc_context *warc);
bool secure_dns_read_response (const struct url *u, int sock, int *status_code,
                               const char **http_protocol, char **content_type,
                               char **response_body, wgint *response_length,
                               bool *connection_close, struct dns_warc_context *warc);

#endif /* HAVE_LIBCARES */
#endif /* DNS_H */

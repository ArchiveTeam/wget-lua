/* Declarations for HTTP.
   Copyright (C) 2005-2011, 2015, 2018-2022 Free Software Foundation,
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

#ifndef HTTP_H
#define HTTP_H

#include "hsts.h"

/* Lowercased request HTTP protocol. */
#define REQUEST_PROTOCOL "http/1.1"

typedef enum
{
  ENC_INVALID = -1,             /* invalid encoding */
  ENC_NONE = 0,                 /* no special encoding */
  ENC_GZIP,                     /* gzip compression */
  ENC_DEFLATE,                  /* deflate compression */
  ENC_COMPRESS,                 /* compress compression */
  ENC_BROTLI,                   /* brotli compression */
  ENC_ZSTD                      /* zstd compression */
} encoding_t;

struct url;
struct request;
struct response;

enum rp {
  rel_none, rel_name, rel_value, rel_both
};

struct http_header
{
  char *name;
  char *value;
  struct http_header *next;
};

struct http_stat
{
  wgint len;                    /* received length */
  wgint contlen;                /* expected length */
  wgint restval;                /* the restart value */
  int res;                      /* the result of last read */
  char *rderrmsg;               /* error message from read error */
  char *newloc;                 /* new location (redirection) */
  char *remote_time;            /* remote time-stamp string */
  char *error;                  /* textual HTTP error */
  int statcode;                 /* status code */
  char *message;                /* status message */
  char *request_headers;        /* raw HTTP request line and headers */
  char *response_headers;       /* raw HTTP status line and headers */
  char *request_body;           /* request body from --body-data or Lua body_data */
  wgint rd_size;                /* amount of data read from socket */
  double dltime;                /* time it took to download the data */
  const char *referer;          /* value of the referer header. */
  char *local_file;             /* local file name. */
  bool existence_checked;       /* true if we already checked for a file's
                                   existence after having begun to download
                                   (needed in gethttp for when connection is
                                   interrupted/restarted. */
  bool timestamp_checked;       /* true if pre-download time-stamping checks
                                 * have already been performed */
  char *orig_file_name;         /* name of file to compare for time-stamping
                                 * (might be != local_file if -K is set) */
  wgint orig_file_size;         /* size of file to compare for time-stamping */
  time_t orig_file_tstamp;      /* time-stamp of file to compare for
                                 * time-stamping */
#ifdef HAVE_METALINK
  metalink_t *metalink;
#endif

  encoding_t local_encoding;    /* the encoding of the local file */
  encoding_t remote_encoding;   /* the encoding of the remote file */
  encoding_t warc_payload_decoding; /* encoding to decode for the WARC
                                       decoded payload digest, or
                                       ENC_INVALID if unavailable */

  bool temporary;               /* downloading a temporary file */
};

uerr_t http_loop (const struct url *, struct url *, char **, char **, const char *,
                  int *, struct url *, struct iri *);
void save_cookies (void);
void http_cleanup (void);
time_t http_atotm (const char *);

typedef struct {
  /* A token consists of characters in the [b, e) range. */
  const char *b, *e;
} param_token;
bool extract_param (const char **, param_token *, param_token *, char, bool *);
char *http_format_host_header (const struct url *);
struct request *request_new (const char *, char *);
void request_set_header (struct request *, const char *, const char *, enum rp);
void request_set_user_header (struct request *, const char *);
int request_send (const struct request *, int, const unsigned char *, size_t,
                  FILE *, char **);
void request_free (struct request **);
char *read_http_response_head (int);
struct response *resp_new (char *);
int resp_header_locate (const struct response *, const char *, int,
                        const char **, const char **);
char *resp_header_strdup (const struct response *, const char *);
int resp_status (const struct response *, char **, const char **);
void resp_free (struct response **);
struct http_header *http_parse_raw_headers (const char *raw_headers,
                                            char **status_line_out);

#endif /* HTTP_H */

/* Declarations of WARC helper methods. */
#ifndef WARC_H
#define WARC_H

#include "host.h"

void warc_init (void);
void warc_close (void);
void warc_uuid_str (char *id_str, size_t urn_size);

char * warc_timestamp (char *timestamp, size_t timestamp_size);
#ifdef HAVE_SSL
const char * warc_protocol_to_string (enum secure_protocol protocol);
#endif

FILE * warc_tempfile (void);

bool warc_write_request_record (const char *url, const char *timestamp_str,
  const char *record_id, const char *concurrent_to_id, const ip_address *ip, FILE *body,
  off_t payload_offset, const char *content_type, const char **protocol,
  const char *cipher_name);
bool warc_write_response_record (const char *url, const char *timestamp_str,
  const char *concurrent_to_uuid, const ip_address *ip, FILE *body, off_t payload_offset,
  const char *mime_type, int response_code, const char *redirect_location,
  char *sha1_payload, char *sha1_res_payload_decoded, const char *content_type,
  const char **protocol, const char *cipher_name, const char *record_id);
bool warc_write_resource_record (const char *resource_uuid, const char *url,
  const char *timestamp_str, const char *concurrent_to_uuid, const ip_address *ip,
  const char *content_type, FILE *body, off_t payload_offset, const char **protocol,
  const char *cipher_name);
bool warc_write_metadata_record (const char *record_uuid, const char *url,
  const char *timestamp_str, const char *concurrent_to_uuid, ip_address *ip,
  const char *content_type, FILE *body, off_t payload_offset, const char **protocol,
  const char *cipher_name);

#endif /* WARC_H */

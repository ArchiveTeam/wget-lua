/* DNS messages and representation the WARC.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "c-strcase.h"
#include "dns.h"
#include "http.h"
#include "ptimer.h"
#include "url.h"
#include "utils.h"
#include "warc.h"

enum dns_text_section
{
  WGET_SECTION_ANSWER = 0,
  WGET_SECTION_AUTHORITY = 1,
  WGET_SECTION_ADDITIONAL = 2
};

static const char *const section_names[] = {
  [WGET_SECTION_ANSWER] = "ANSWER",
  [WGET_SECTION_AUTHORITY] = "AUTHORITY",
  [WGET_SECTION_ADDITIONAL] = "ADDITIONAL"
};

struct dns_text_record
{
  char *name;
  enum dns_text_section section;
  uint32_t ttl;
  int class;
  int type;
  const unsigned char *rdata;
  size_t rdata_length;
};

struct dns_opt_option
{
  int code;
  int length;
  const unsigned char *data;
};

static unsigned short request_flags = ARES_FLAG_RD;
static unsigned short request_edns_flags;
static enum {
  COOKIE_AUTO,
  COOKIE_FIXED,
  COOKIE_OMIT
} request_cookie;
static struct {
  struct dns_opt_option option;
  const char *list;
} *request_options;
static size_t request_option_count;

/* The following are parts of the definitions in the IANA DNS parameters at
   https://www.iana.org/assignments/dns-parameters , with some names chosen
   according to what `dig` picks in their representation. */
enum dns_class
{
  WGET_CLASS_IN = ARES_CLASS_IN, // 1
  WGET_CLASS_CH = ARES_CLASS_CHAOS, // 3
  WGET_CLASS_HS = ARES_CLASS_HESIOD, // 4
  WGET_CLASS_NONE = ARES_CLASS_NONE, // 254
  WGET_CLASS_ANY = ARES_CLASS_ANY // 255
};

enum dns_rr_type
{
  WGET_RR_A = ARES_REC_TYPE_A, // 1
  WGET_RR_NS = ARES_REC_TYPE_NS, // 2
  WGET_RR_MD = 3,
  WGET_RR_MF = 4,
  WGET_RR_CNAME = ARES_REC_TYPE_CNAME, // 5
  WGET_RR_SOA = ARES_REC_TYPE_SOA, // 6
  WGET_RR_MB = 7,
  WGET_RR_MG = 8,
  WGET_RR_MR = 9,
  WGET_RR_NULL = 10,
  WGET_RR_WKS = 11,
  WGET_RR_PTR = ARES_REC_TYPE_PTR, // 12
  WGET_RR_HINFO = ARES_REC_TYPE_HINFO, // 13
  WGET_RR_MINFO = 14,
  WGET_RR_MX = ARES_REC_TYPE_MX, // 15
  WGET_RR_TXT = ARES_REC_TYPE_TXT, // 16
  WGET_RR_RP = 17,
  WGET_RR_AFSDB = 18,
  WGET_RR_X25 = 19,
  WGET_RR_ISDN = 20,
  WGET_RR_RT = 21,
  WGET_RR_NSAP = 22,
  WGET_RR_NSAP_PTR = 23,
  WGET_RR_SIG = ARES_REC_TYPE_SIG, // 24
  WGET_RR_KEY = 25,
  WGET_RR_PX = 26,
  WGET_RR_GPOS = 27,
  WGET_RR_AAAA = ARES_REC_TYPE_AAAA, // 28
  WGET_RR_LOC = 29,
  WGET_RR_NXT = 30,
  WGET_RR_EID = 31,
  WGET_RR_NIMLOC = 32,
  WGET_RR_SRV = ARES_REC_TYPE_SRV, // 33
  WGET_RR_ATMA = 34,
  WGET_RR_NAPTR = ARES_REC_TYPE_NAPTR, // 35
  WGET_RR_KX = 36,
  WGET_RR_CERT = 37,
  WGET_RR_A6 = 38,
  WGET_RR_DNAME = 39,
  WGET_RR_SINK = 40,
  WGET_RR_OPT = ARES_REC_TYPE_OPT, // 41
  WGET_RR_APL = 42,
  WGET_RR_DS = 43,
  WGET_RR_SSHFP = 44,
  WGET_RR_IPSECKEY = 45,
  WGET_RR_RRSIG = 46,
  WGET_RR_NSEC = 47,
  WGET_RR_DNSKEY = 48,
  WGET_RR_DHCID = 49,
  WGET_RR_NSEC3 = 50,
  WGET_RR_NSEC3PARAM = 51,
  WGET_RR_TLSA = ARES_REC_TYPE_TLSA, // 52
  WGET_RR_SMIMEA = 53,
  WGET_RR_DELEGPARAM = 54,
  WGET_RR_HIP = 55,
  WGET_RR_NINFO = 56,
  WGET_RR_RKEY = 57,
  WGET_RR_TALINK = 58,
  WGET_RR_CDS = 59,
  WGET_RR_CDNSKEY = 60,
  WGET_RR_OPENPGPKEY = 61,
  WGET_RR_CSYNC = 62,
  WGET_RR_ZONEMD = 63,
  WGET_RR_SVCB = ARES_REC_TYPE_SVCB, // 64
  WGET_RR_HTTPS = ARES_REC_TYPE_HTTPS, // 65
  WGET_RR_DSYNC = 66,
  WGET_RR_HHIT = 67,
  WGET_RR_BRID = 68,
  WGET_RR_UNECE = 69,
  WGET_RR_ISO = 70,
  WGET_RR_SPF = 99,
  WGET_RR_UINFO = 100,
  WGET_RR_UID = 101,
  WGET_RR_GID = 102,
  WGET_RR_UNSPEC = 103,
  WGET_RR_NID = 104,
  WGET_RR_L32 = 105,
  WGET_RR_L64 = 106,
  WGET_RR_LP = 107,
  WGET_RR_EUI48 = 108,
  WGET_RR_EUI64 = 109,
  WGET_RR_NXNAME = 128,
  WGET_RR_TKEY = 249,
  WGET_RR_TSIG = 250,
  WGET_RR_IXFR = 251,
  WGET_RR_AXFR = 252,
  WGET_RR_MAILB = 253,
  WGET_RR_MAILA = 254,
  WGET_RR_ANY = ARES_REC_TYPE_ANY, // 255
  WGET_RR_URI = ARES_REC_TYPE_URI, // 256
  WGET_RR_CAA = ARES_REC_TYPE_CAA, // 257
  WGET_RR_AVC = 258,
  WGET_RR_DOA = 259,
  WGET_RR_AMTRELAY = 260,
  WGET_RR_RESINFO = 261,
  WGET_RR_WALLET = 262,
  WGET_RR_CLA = 263,
  WGET_RR_IPN = 264,
  WGET_RR_TA = 32768,
  WGET_RR_DLV = 32769,
  WGET_RR_DELEG = 61440
};

enum dns_opcode
{
  WGET_OPCODE_QUERY = ARES_OPCODE_QUERY, // 0
  WGET_OPCODE_IQUERY = ARES_OPCODE_IQUERY, // 1
  WGET_OPCODE_STATUS = ARES_OPCODE_STATUS, // 2
  WGET_OPCODE_NOTIFY = ARES_OPCODE_NOTIFY, // 4
  WGET_OPCODE_UPDATE = ARES_OPCODE_UPDATE, // 5
  WGET_OPCODE_DSO = 6
};

enum dns_rcode
{
  WGET_RCODE_NOERROR = ARES_RCODE_NOERROR, // 0
  WGET_RCODE_FORMERR = ARES_RCODE_FORMERR, // 1
  WGET_RCODE_SERVFAIL = ARES_RCODE_SERVFAIL, // 2
  WGET_RCODE_NXDOMAIN = ARES_RCODE_NXDOMAIN, // 3
  WGET_RCODE_NOTIMP = ARES_RCODE_NOTIMP, // 4
  WGET_RCODE_REFUSED = ARES_RCODE_REFUSED, // 5
  WGET_RCODE_YXDOMAIN = ARES_RCODE_YXDOMAIN, // 6
  WGET_RCODE_YXRRSET = ARES_RCODE_YXRRSET, // 7
  WGET_RCODE_NXRRSET = ARES_RCODE_NXRRSET, // 8
  WGET_RCODE_NOTAUTH = ARES_RCODE_NOTAUTH, // 9
  WGET_RCODE_NOTZONE = ARES_RCODE_NOTZONE, // 10
  WGET_RCODE_DSOTYPENI = ARES_RCODE_DSOTYPEI, // 11
  WGET_RCODE_BADVERS = 16,
  WGET_RCODE_BADKEY = ARES_RCODE_BADKEY, // 17
  WGET_RCODE_BADTIME = ARES_RCODE_BADTIME, // 18
  WGET_RCODE_BADMODE = ARES_RCODE_BADMODE, // 19
  WGET_RCODE_BADNAME = ARES_RCODE_BADNAME, // 20
  WGET_RCODE_BADALG = ARES_RCODE_BADALG, // 21
  WGET_RCODE_BADTRUNC = ARES_RCODE_BADTRUNC, // 22
  WGET_RCODE_BADCOOKIE = ARES_RCODE_BADCOOKIE // 23
};

enum edns_option_code
{
  WGET_EDNS_LLQ = ARES_OPT_PARAM_LLQ, // 1
  WGET_EDNS_UPDATE_LEASE = ARES_OPT_PARAM_UL, // 2
  WGET_EDNS_NSID = ARES_OPT_PARAM_NSID, // 3
  WGET_EDNS_DAU = ARES_OPT_PARAM_DAU, // 5
  WGET_EDNS_DHU = ARES_OPT_PARAM_DHU, // 6
  WGET_EDNS_N3U = ARES_OPT_PARAM_N3U, // 7
  WGET_EDNS_CLIENT_SUBNET = ARES_OPT_PARAM_EDNS_CLIENT_SUBNET, // 8
  WGET_EDNS_EXPIRE = ARES_OPT_PARAM_EDNS_EXPIRE, // 9
  WGET_EDNS_COOKIE = ARES_OPT_PARAM_COOKIE, // 10
  WGET_EDNS_TCP_KEEPALIVE = ARES_OPT_PARAM_EDNS_TCP_KEEPALIVE, // 11
  WGET_EDNS_PADDING = ARES_OPT_PARAM_PADDING, // 12
  WGET_EDNS_CHAIN = ARES_OPT_PARAM_CHAIN, // 13
  WGET_EDNS_KEY_TAG = ARES_OPT_PARAM_EDNS_KEY_TAG, // 14
  WGET_EDNS_EDE = ARES_OPT_PARAM_EXTENDED_DNS_ERROR, // 15
  WGET_EDNS_CLIENT_TAG = 16,
  WGET_EDNS_SERVER_TAG = 17,
  WGET_EDNS_REPORT_CHANNEL = 18,
  WGET_EDNS_ZONEVERSION = 19,
  WGET_EDNS_MQTYPE_QUERY = 20,
  WGET_EDNS_MQTYPE_RESPONSE = 21,
  WGET_EDNS_EDE_EXTRA_TEXT_LANGUAGE = 22,
  WGET_EDNS_FILTERING_CONTACT = 23,
  WGET_EDNS_FILTERING_ORGANIZATION = 24,
  WGET_EDNS_FILTERING_DB = 25,
  WGET_EDNS_STRUCTURED_DNS_ERROR = 26,
  WGET_EDNS_UMBRELLA_IDENT = 20292,
  WGET_EDNS_DEVICE_ID = 26946
};

#define DNS_BIT(n) (1u << (15 - (n)))
enum dns_header_flag
{
  WGET_DNS_QR = DNS_BIT (0),
  WGET_DNS_AA = DNS_BIT (5),
  WGET_DNS_TC = DNS_BIT (6),
  WGET_DNS_RD = DNS_BIT (7),
  WGET_DNS_RA = DNS_BIT (8),
  WGET_DNS_Z = DNS_BIT (9),
  WGET_DNS_AD = DNS_BIT (10),
  WGET_DNS_CD = DNS_BIT (11)
};

enum edns_flag
{
  WGET_EDNS_DO = DNS_BIT (0),
  WGET_EDNS_CO = DNS_BIT (1),
  WGET_EDNS_DE = DNS_BIT (2)
};

enum edns_version
{
  WGET_EDNS_VERSION_0 = 0
};

enum ede_code
{
  WGET_EDE_OTHER_ERROR = 0,
  WGET_EDE_UNSUPPORTED_DNSKEY_ALGORITHM = 1,
  WGET_EDE_UNSUPPORTED_DS_DIGEST_TYPE = 2,
  WGET_EDE_STALE_ANSWER = 3,
  WGET_EDE_FORGED_ANSWER = 4,
  WGET_EDE_DNSSEC_INDETERMINATE = 5,
  WGET_EDE_DNSSEC_BOGUS = 6,
  WGET_EDE_SIGNATURE_EXPIRED = 7,
  WGET_EDE_SIGNATURE_NOT_YET_VALID = 8,
  WGET_EDE_DNSKEY_MISSING = 9,
  WGET_EDE_RRSIGS_MISSING = 10,
  WGET_EDE_NO_ZONE_KEY_BIT_SET = 11,
  WGET_EDE_NSEC_MISSING = 12,
  WGET_EDE_CACHED_ERROR = 13,
  WGET_EDE_NOT_READY = 14,
  WGET_EDE_BLOCKED = 15,
  WGET_EDE_CENSORED = 16,
  WGET_EDE_FILTERED = 17,
  WGET_EDE_PROHIBITED = 18,
  WGET_EDE_STALE_NXDOMAIN_ANSWER = 19,
  WGET_EDE_NOT_AUTHORITATIVE = 20,
  WGET_EDE_NOT_SUPPORTED = 21,
  WGET_EDE_NO_REACHABLE_AUTHORITY = 22,
  WGET_EDE_NETWORK_ERROR = 23,
  WGET_EDE_INVALID_DATA = 24,
  WGET_EDE_SIGNATURE_EXPIRED_BEFORE_VALID = 25,
  WGET_EDE_TOO_EARLY = 26,
  WGET_EDE_UNSUPPORTED_NSEC3_ITERATIONS_VALUE = 27,
  WGET_EDE_UNABLE_TO_CONFORM_TO_POLICY = 28,
  WGET_EDE_SYNTHESIZED = 29,
  WGET_EDE_INVALID_QUERY_TYPE = 30,
  WGET_EDE_RATE_LIMITED = 31,
  WGET_EDE_OVER_QUOTA = 32,
  WGET_EDE_NEGATIVE_TRUST_ANCHOR = 33,
  WGET_EDE_NEW_DELEGATION_ONLY = 34,
  WGET_EDE_BLOCKED_BY_UPSTREAM_DNS_SERVER = 35
};

enum ecs_address_family
{
  WGET_ECS_IPV4 = 1,
  WGET_ECS_IPV6 = 2
};

enum zoneversion_type
{
  WGET_ZONEVERSION_SOA_SERIAL = 0
};

/* c-ares uses its own bits for the DNS flags. For EDNS flags the regular
   EDNS bits are used. */
static const struct request_flag {
  const char *name;
  unsigned short message_mask;
  unsigned short ares_mask;
} request_flag_names[] = {
  { "aa", WGET_DNS_AA, ARES_FLAG_AA }, // bit 1
  { "tc", WGET_DNS_TC, ARES_FLAG_TC }, // bit 2
  { "rd", WGET_DNS_RD, ARES_FLAG_RD }, // bit 3
  { "ra", WGET_DNS_RA, ARES_FLAG_RA }, // bit 4
  { NULL, WGET_DNS_Z, ARES_FLAG_Z }, // bit 7
  { "ad", WGET_DNS_AD, ARES_FLAG_AD }, // bit 5
  { "cd", WGET_DNS_CD, ARES_FLAG_CD }, // bit 6
  { "do", WGET_EDNS_DO, 0 },
  { "co", WGET_EDNS_CO, 0 },
  { "de", WGET_EDNS_DE, 0 }
};

struct dns_code
{
  int value;
  const char *name;
};

static const struct dns_code dns_classes[] = {
  { WGET_CLASS_IN, "IN" },
  { WGET_CLASS_CH, "CH" },
  { WGET_CLASS_HS, "HS" },
  { WGET_CLASS_NONE, "NONE" },
  { WGET_CLASS_ANY, "ANY" },
};

static const struct dns_code dns_types[] = {
  { WGET_RR_A, "A" },
  { WGET_RR_NS, "NS" },
  { WGET_RR_MD, "MD" },
  { WGET_RR_MF, "MF" },
  { WGET_RR_CNAME, "CNAME" },
  { WGET_RR_SOA, "SOA" },
  { WGET_RR_MB, "MB" },
  { WGET_RR_MG, "MG" },
  { WGET_RR_MR, "MR" },
  { WGET_RR_NULL, "NULL" },
  { WGET_RR_WKS, "WKS" },
  { WGET_RR_PTR, "PTR" },
  { WGET_RR_HINFO, "HINFO" },
  { WGET_RR_MINFO, "MINFO" },
  { WGET_RR_MX, "MX" },
  { WGET_RR_TXT, "TXT" },
  { WGET_RR_RP, "RP" },
  { WGET_RR_AFSDB, "AFSDB" },
  { WGET_RR_X25, "X25" },
  { WGET_RR_ISDN, "ISDN" },
  { WGET_RR_RT, "RT" },
  { WGET_RR_NSAP, "NSAP" },
  { WGET_RR_NSAP_PTR, "NSAP-PTR" },
  { WGET_RR_SIG, "SIG" },
  { WGET_RR_KEY, "KEY" },
  { WGET_RR_PX, "PX" },
  { WGET_RR_GPOS, "GPOS" },
  { WGET_RR_AAAA, "AAAA" },
  { WGET_RR_LOC, "LOC" },
  { WGET_RR_NXT, "NXT" },
  { WGET_RR_EID, "EID" },
  { WGET_RR_NIMLOC, "NIMLOC" },
  { WGET_RR_SRV, "SRV" },
  { WGET_RR_ATMA, "ATMA" },
  { WGET_RR_NAPTR, "NAPTR" },
  { WGET_RR_KX, "KX" },
  { WGET_RR_CERT, "CERT" },
  { WGET_RR_A6, "A6" },
  { WGET_RR_DNAME, "DNAME" },
  { WGET_RR_SINK, "SINK" },
  { WGET_RR_OPT, "OPT" },
  { WGET_RR_APL, "APL" },
  { WGET_RR_DS, "DS" },
  { WGET_RR_SSHFP, "SSHFP" },
  { WGET_RR_IPSECKEY, "IPSECKEY" },
  { WGET_RR_RRSIG, "RRSIG" },
  { WGET_RR_NSEC, "NSEC" },
  { WGET_RR_DNSKEY, "DNSKEY" },
  { WGET_RR_DHCID, "DHCID" },
  { WGET_RR_NSEC3, "NSEC3" },
  { WGET_RR_NSEC3PARAM, "NSEC3PARAM" },
  { WGET_RR_TLSA, "TLSA" },
  { WGET_RR_SMIMEA, "SMIMEA" },
  { WGET_RR_DELEGPARAM, "DELEGPARAM" },
  { WGET_RR_HIP, "HIP" },
  { WGET_RR_NINFO, "NINFO" },
  { WGET_RR_RKEY, "RKEY" },
  { WGET_RR_TALINK, "TALINK" },
  { WGET_RR_CDS, "CDS" },
  { WGET_RR_CDNSKEY, "CDNSKEY" },
  { WGET_RR_OPENPGPKEY, "OPENPGPKEY" },
  { WGET_RR_CSYNC, "CSYNC" },
  { WGET_RR_ZONEMD, "ZONEMD" },
  { WGET_RR_SVCB, "SVCB" },
  { WGET_RR_HTTPS, "HTTPS" },
  { WGET_RR_DSYNC, "DSYNC" },
  { WGET_RR_HHIT, "HHIT" },
  { WGET_RR_BRID, "BRID" },
  { WGET_RR_UNECE, "UNECE" },
  { WGET_RR_ISO, "ISO" },
  { WGET_RR_SPF, "SPF" },
  { WGET_RR_UINFO, "UINFO" },
  { WGET_RR_UID, "UID" },
  { WGET_RR_GID, "GID" },
  { WGET_RR_UNSPEC, "UNSPEC" },
  { WGET_RR_NID, "NID" },
  { WGET_RR_L32, "L32" },
  { WGET_RR_L64, "L64" },
  { WGET_RR_LP, "LP" },
  { WGET_RR_EUI48, "EUI48" },
  { WGET_RR_EUI64, "EUI64" },
  { WGET_RR_NXNAME, "NXNAME" },
  { WGET_RR_TKEY, "TKEY" },
  { WGET_RR_TSIG, "TSIG" },
  { WGET_RR_IXFR, "IXFR" },
  { WGET_RR_AXFR, "AXFR" },
  { WGET_RR_MAILB, "MAILB" },
  { WGET_RR_MAILA, "MAILA" },
  { WGET_RR_ANY, "*" },
  { WGET_RR_URI, "URI" },
  { WGET_RR_CAA, "CAA" },
  { WGET_RR_AVC, "AVC" },
  { WGET_RR_DOA, "DOA" },
  { WGET_RR_AMTRELAY, "AMTRELAY" },
  { WGET_RR_RESINFO, "RESINFO" },
  { WGET_RR_WALLET, "WALLET" },
  { WGET_RR_CLA, "CLA" },
  { WGET_RR_IPN, "IPN" },
  { WGET_RR_TA, "TA" },
  { WGET_RR_DLV, "DLV" },
  { WGET_RR_DELEG, "DELEG" },
};

static const struct dns_code dns_opcodes[] = {
  { WGET_OPCODE_QUERY, "QUERY" },
  { WGET_OPCODE_IQUERY, "IQUERY" },
  { WGET_OPCODE_STATUS, "STATUS" },
  { WGET_OPCODE_NOTIFY, "NOTIFY" },
  { WGET_OPCODE_UPDATE, "UPDATE" },
  { WGET_OPCODE_DSO, "DSO" },
};

static const struct dns_code dns_rcodes[] = {
  { WGET_RCODE_NOERROR, "NOERROR" },
  { WGET_RCODE_FORMERR, "FORMERR" },
  { WGET_RCODE_SERVFAIL, "SERVFAIL" },
  { WGET_RCODE_NXDOMAIN, "NXDOMAIN" },
  { WGET_RCODE_NOTIMP, "NOTIMP" },
  { WGET_RCODE_REFUSED, "REFUSED" },
  { WGET_RCODE_YXDOMAIN, "YXDOMAIN" },
  { WGET_RCODE_YXRRSET, "YXRRSET" },
  { WGET_RCODE_NXRRSET, "NXRRSET" },
  { WGET_RCODE_NOTAUTH, "NOTAUTH" },
  { WGET_RCODE_NOTZONE, "NOTZONE" },
  { WGET_RCODE_DSOTYPENI, "DSOTYPENI" },
  { WGET_RCODE_BADVERS, "BADVERS" },
  { WGET_RCODE_BADKEY, "BADKEY" },
  { WGET_RCODE_BADTIME, "BADTIME" },
  { WGET_RCODE_BADMODE, "BADMODE" },
  { WGET_RCODE_BADNAME, "BADNAME" },
  { WGET_RCODE_BADALG, "BADALG" },
  { WGET_RCODE_BADTRUNC, "BADTRUNC" },
  { WGET_RCODE_BADCOOKIE, "BADCOOKIE" },
};

static const struct dns_code edns_options[] = {
  { WGET_EDNS_LLQ, "LLQ" },
  { WGET_EDNS_UPDATE_LEASE, "UPDATE-LEASE" },
  { WGET_EDNS_NSID, "NSID" },
  { WGET_EDNS_DAU, "DAU" },
  { WGET_EDNS_DHU, "DHU" },
  { WGET_EDNS_N3U, "N3U" },
  { WGET_EDNS_CLIENT_SUBNET, "CLIENT-SUBNET" },
  { WGET_EDNS_EXPIRE, "EXPIRE" },
  { WGET_EDNS_COOKIE, "COOKIE" },
  { WGET_EDNS_TCP_KEEPALIVE, "TCP-KEEPALIVE" },
  { WGET_EDNS_PADDING, "PADDING" },
  { WGET_EDNS_CHAIN, "CHAIN" },
  { WGET_EDNS_KEY_TAG, "KEY-TAG" },
  { WGET_EDNS_EDE, "EDE" },
  { WGET_EDNS_CLIENT_TAG, "CLIENT-TAG" },
  { WGET_EDNS_SERVER_TAG, "SERVER-TAG" },
  { WGET_EDNS_REPORT_CHANNEL, "Report-Channel" },
  { WGET_EDNS_ZONEVERSION, "ZONEVERSION" },
  { WGET_EDNS_MQTYPE_QUERY, "MQTYPE-Query" },
  { WGET_EDNS_MQTYPE_RESPONSE, "MQTYPE-Response" },
  { WGET_EDNS_EDE_EXTRA_TEXT_LANGUAGE, "EDE-EXTRA-TEXT-LANGUAGE" },
  { WGET_EDNS_FILTERING_CONTACT, "FILTERING-CONTACT" },
  { WGET_EDNS_FILTERING_ORGANIZATION, "FILTERING-ORGANIZATION" },
  { WGET_EDNS_FILTERING_DB, "FILTERING-DB" },
  { WGET_EDNS_STRUCTURED_DNS_ERROR, "Structured DNS Error" },
  { WGET_EDNS_UMBRELLA_IDENT, "Umbrella Ident" },
  { WGET_EDNS_DEVICE_ID, "DeviceID" },
};

static const struct dns_code ede_codes[] = {
  { WGET_EDE_OTHER_ERROR, "Other Error" },
  { WGET_EDE_UNSUPPORTED_DNSKEY_ALGORITHM, "Unsupported DNSKEY Algorithm" },
  { WGET_EDE_UNSUPPORTED_DS_DIGEST_TYPE, "Unsupported DS Digest Type" },
  { WGET_EDE_STALE_ANSWER, "Stale Answer" },
  { WGET_EDE_FORGED_ANSWER, "Forged Answer" },
  { WGET_EDE_DNSSEC_INDETERMINATE, "DNSSEC Indeterminate" },
  { WGET_EDE_DNSSEC_BOGUS, "DNSSEC Bogus" },
  { WGET_EDE_SIGNATURE_EXPIRED, "Signature Expired" },
  { WGET_EDE_SIGNATURE_NOT_YET_VALID, "Signature Not Yet Valid" },
  { WGET_EDE_DNSKEY_MISSING, "DNSKEY Missing" },
  { WGET_EDE_RRSIGS_MISSING, "RRSIGs Missing" },
  { WGET_EDE_NO_ZONE_KEY_BIT_SET, "No Zone Key Bit Set" },
  { WGET_EDE_NSEC_MISSING, "NSEC Missing" },
  { WGET_EDE_CACHED_ERROR, "Cached Error" },
  { WGET_EDE_NOT_READY, "Not Ready" },
  { WGET_EDE_BLOCKED, "Blocked" },
  { WGET_EDE_CENSORED, "Censored" },
  { WGET_EDE_FILTERED, "Filtered" },
  { WGET_EDE_PROHIBITED, "Prohibited" },
  { WGET_EDE_STALE_NXDOMAIN_ANSWER, "Stale NXDomain Answer" },
  { WGET_EDE_NOT_AUTHORITATIVE, "Not Authoritative" },
  { WGET_EDE_NOT_SUPPORTED, "Not Supported" },
  { WGET_EDE_NO_REACHABLE_AUTHORITY, "No Reachable Authority" },
  { WGET_EDE_NETWORK_ERROR, "Network Error" },
  { WGET_EDE_INVALID_DATA, "Invalid Data" },
  { WGET_EDE_SIGNATURE_EXPIRED_BEFORE_VALID, "Signature Expired before Valid" },
  { WGET_EDE_TOO_EARLY, "Too Early" },
  { WGET_EDE_UNSUPPORTED_NSEC3_ITERATIONS_VALUE, "Unsupported NSEC3 Iterations Value" },
  { WGET_EDE_UNABLE_TO_CONFORM_TO_POLICY, "Unable to conform to policy" },
  { WGET_EDE_SYNTHESIZED, "Synthesized" },
  { WGET_EDE_INVALID_QUERY_TYPE, "Invalid Query Type" },
  { WGET_EDE_RATE_LIMITED, "Rate Limited" },
  { WGET_EDE_OVER_QUOTA, "Over Quota" },
  { WGET_EDE_NEGATIVE_TRUST_ANCHOR, "Negative Trust Anchor" },
  { WGET_EDE_NEW_DELEGATION_ONLY, "New Delegation Only" },
  { WGET_EDE_BLOCKED_BY_UPSTREAM_DNS_SERVER, "Blocked by Upstream DNS Server" },
};

static const struct dns_code zoneversion_types[] = {
  { WGET_ZONEVERSION_SOA_SERIAL, "SOA-SERIAL" },
};

/* Get the assigned text for a code, or create a string from the prefix and
   number if a prefix was given. */
static const char *
dns_lookup_code (const struct dns_code *codes, size_t count, int value,
                 const char *prefix, char *buf, size_t size)
{
  for (size_t i = 0; i < count; i++)
    if (codes[i].value == value)
      return codes[i].name;

  if (prefix == NULL)
    return NULL;
  snprintf (buf, size, "%s%d", prefix, value);
  return buf;
}

#define dns_code_name(codes, value) \
  dns_lookup_code (codes, countof (codes), value, NULL, NULL, 0)
#define dns_code_to_text(codes, value, prefix, buf) \
  dns_lookup_code (codes, countof (codes), value, prefix, buf, sizeof (buf))

/* Process CODE[:HEX] and no-CODE. Repeated codes are allowed. */
static bool
set_request_option (const char *spec, const char *list)
{
  bool set = c_strncasecmp (spec, "no-", 3) != 0;
  if (!set)
    spec += 3;
  char *end;
  long code = strtol (spec, &end, 10);

  if (!c_isdigit (*spec)
      || code > UINT16_MAX
      || (*end && (!set || *end != ':')))
    return false;

  const char *hex = *end ? end + 1 : end;
  size_t digits = strlen (hex);
  if (digits % 2
      || digits / 2 > UINT16_MAX
      || strspn (hex, "0123456789abcdefABCDEF") != digits)
    return false;

  /* By default c-ares sends a cookie with UDP DNS, so if it set to be
     omitted, it needs to be explicitly handled for that. */
  if (code == WGET_EDNS_COOKIE)
    request_cookie = set ? COOKIE_FIXED : COOKIE_OMIT;

  /* Append by default, or reuse the first entry for this code from an
     earlier list. */
  size_t slot = request_option_count;
  size_t kept = 0;
  for (size_t i = 0; i < request_option_count; i++)
    {
      if (request_options[i].option.code == code
          && (!set || request_options[i].list != list))
        {
          xfree (request_options[i].option.data);
          if (!set || slot != request_option_count)
            continue;
          slot = kept;
        }
      request_options[kept++] = request_options[i];
    }
  request_option_count = kept;

  if (!set)
    return true;

  if (slot == request_option_count)
    {
      request_option_count++;
      request_options = xreallocarray (request_options, request_option_count,
                                       sizeof (*request_options));
    }

  size_t length = digits / 2;
  unsigned char *data = length ? xmalloc (length) : NULL;
  for (size_t j = 0; j < length; j++, hex += 2)
    data[j] = X2DIGITS_TO_NUM (hex[0], hex[1]);

  request_options[slot].option = (struct dns_opt_option) {
    .code = code,
    .length = length,
    .data = data
  };
  request_options[slot].list = list;

  return true;
}

/* Find and set a request flag by name or bit. */
static unsigned short
request_flag_mask (const char *name, unsigned short **field)
{
  bool dns = c_strncasecmp (name, "dns:", 4) == 0;
  bool edns = c_strncasecmp (name, "edns:", 5) == 0;
  unsigned short message_mask = 0;

  *field = &request_edns_flags;
  /* Find the bit. */
  if (dns || edns)
    {
      const char *number = name + (edns ? 5 : 4);
      char *end;
      long bit = strtol (number, &end, 10);

      if (!c_isdigit (*number) || *end || bit > 15)
        return 0;

      message_mask = DNS_BIT (bit);
      /* c-ares uses the same bit as IANA for EDNS, so return. */
      if (edns)
        return message_mask;
    }

  /* Find the DNS flag by mask or name string. */
  for (size_t i = 0; i < countof (request_flag_names); i++)
    {
      const struct request_flag *flag = &request_flag_names[i];

      if (dns)
        {
          if (!flag->ares_mask || flag->message_mask != message_mask)
            continue;
        }
      else
        {
          if (!flag->name || c_strcasecmp (name, flag->name) != 0)
            continue;
          if (!flag->ares_mask)
            return flag->message_mask;
        }

      *field = &request_flags;
      return flag->ares_mask;
    }
  return 0;
}

/* Check validity of the --dns-request-flags and --dns-edns-option options,
   and set or unset their values. */
bool
dns_init_request_options (int *channel_flags)
{
  for (char **list = opt.dns_request_flags; list && *list; list++)
    {
      unsigned short seen_dns = 0;
      unsigned short seen_edns = 0;
      char **entries = sepstring (*list);

      for (char **p = entries; *p; p++)
        {
          bool set = c_strncasecmp (*p, "no-", 3) != 0;
          const char *name = set ? *p : *p + 3;
          unsigned short *field;

          unsigned short mask = request_flag_mask (name, &field);
          unsigned short *seen = &seen_edns;
          if (field == &request_flags)
            seen = &seen_dns;

          if (!mask || (*seen & mask))
            {
              if (!mask)
                fprintf (stderr, _("Unknown DNS request flag '%s'.\n"), *p);
              else
                fprintf (stderr, _("Duplicate DNS request flag '%s'.\n"), *p);
              free_vec (entries);
              return false;
            }
          *seen |= mask;

          if (set)
            *field |= mask;
          else
            *field &= ~mask;
        }
      free_vec (entries);
    }

  for (char **list = opt.dns_edns_options; list && *list; list++)
    {
      char **entries = sepstring (*list);

      for (char **p = entries; *p; p++)
        if (!set_request_option (*p, *list))
          {
            fprintf (stderr, _("Invalid --dns-edns-option '%s'.\n"), *p);
            free_vec (entries);
            return false;
          }

      free_vec (entries);
    }

  if (!opt.dns_edns && (request_edns_flags || request_option_count))
    {
      fprintf (stderr, _("EDNS flags and options need --dns-edns.\n"));
      return false;
    }

  /* If needed, prevent c-ares from automatically setting a cookie for UDP. */
  if (request_cookie != COOKIE_AUTO)
    *channel_flags |= ARES_FLAG_NOAUTOCOOKIE;

  return true;
}

void
dns_request_options_cleanup (void)
{
  for (size_t i = 0; i < request_option_count; i++)
    xfree (request_options[i].option.data);
  xfree (request_options);
  request_option_count = 0;
  request_flags = ARES_FLAG_RD;
  request_edns_flags = 0;
  request_cookie = COOKIE_AUTO;
}

/* Used by c-ares throuh a callback for raw DNS and directly for DoH and DoT. */
static ares_status_t
dns_build_query (ares_dns_record_t **record, const char *host,
                 ares_dns_class_t dnsclass, ares_dns_rec_type_t type,
                 unsigned short id, ares_dns_flags_t flags, size_t udp_size)
{
  if (opt.dns_request_flags)
    flags = request_flags;

  ares_status_t status = ares_dns_record_create_query (record, host, dnsclass, type,
                                                       id, flags, udp_size);
  if (status != ARES_SUCCESS || !udp_size
      || (!request_edns_flags && !request_option_count))
    return status;

  ares_dns_rr_t *rr = ares_dns_record_rr_get (*record, ARES_SECTION_ADDITIONAL, 0);

  /* Set the requested EDNS options. */
  if (request_edns_flags)
    status = ares_dns_rr_set_u16 (rr, ARES_RR_OPT_FLAGS, request_edns_flags);

  /* Set the request options. */
  for (size_t i = 0; status == ARES_SUCCESS && i < request_option_count; i++)
    {
      const struct dns_opt_option *option = &request_options[i].option;
      status = ares_dns_rr_set_opt_ex (rr, ARES_RR_OPT_OPTIONS, option->code,
                                       option->data, option->length, ARES_TRUE);
    }

  if (status != ARES_SUCCESS)
    {
      ares_dns_record_destroy (*record);
      *record = NULL;
    }

  return status;
}

/* Find the COOKIE in the OPT record. */
static bool
dns_get_cookie (const ares_dns_record_t *record, const unsigned char **cookie,
                size_t *length)
{
  size_t count = ares_dns_record_rr_cnt (record, ARES_SECTION_ADDITIONAL);
  for (size_t i = 0; i < count; i++)
    {
      const ares_dns_rr_t *rr = ares_dns_record_rr_get_const (record,
                                                              ARES_SECTION_ADDITIONAL, i);
      if (ares_dns_rr_get_type (rr) == ARES_REC_TYPE_OPT)
        return ares_dns_rr_get_opt_byid (rr, ARES_RR_OPT_OPTIONS, WGET_EDNS_COOKIE,
                                         cookie, length);
    }
  return false;
}

/* Check the validity of the first COOKIE in the response against the one
   from the request. */
static ares_bool_t
dns_fixed_cookie_matches (const ares_dns_record_t *request,
                          const ares_dns_record_t *response)
{
  const unsigned char *sent, *echo;
  size_t sent_length, echo_length;

  if (!dns_get_cookie (response, &echo, &echo_length))
    return ares_dns_record_get_rcode (response) != ARES_RCODE_BADCOOKIE;

  /* The response should have the 8 byte cookie from the request, and then
     8 to 32 bytes of extra data. */
  if (echo_length < 16 || echo_length > 40)
    return ARES_FALSE;

  if (!dns_get_cookie (request, &sent, &sent_length))
    return ARES_FALSE;
  if (sent_length < 8)
    return ARES_FALSE;

  return memcmp (sent, echo, 8) == 0;
}

void
dns_set_query_callbacks (ares_channel_t *channel)
{
  ares_set_dns_query_callbacks (
    channel, dns_build_query,
    request_cookie == COOKIE_FIXED ? dns_fixed_cookie_matches : NULL);
}

/* Create a DoH/DoT DNS query and write the raw bytes to `buf`. */
int
dns_create_query (const char *host, int family, unsigned short id, bool edns,
                  unsigned char **buf, size_t *buf_len)
{
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rec_type_t type;

  if (family == AF_INET)
    type = ARES_REC_TYPE_A;
#ifdef ENABLE_IPV6
  else if (family == AF_INET6)
    type = ARES_REC_TYPE_AAAA;
#endif
  else
    return ARES_EBADQUERY;

  int status = dns_build_query (&dnsrec, host, ARES_CLASS_IN, type,
                                id, ARES_FLAG_RD, edns ? 1232 : 0);
  if (status == ARES_SUCCESS)
    status = ares_dns_write (dnsrec, buf, buf_len);

  ares_dns_record_destroy (dnsrec);

  return status;
}

void
dns_message_release (struct dns_message *reply)
{
  ares_dns_record_destroy (reply->record);
  for (int i = 0; i < reply->text_record_count; i++)
    xfree (reply->text_records[i].name);
  xfree (reply->text_records);
  if (reply->al)
    address_list_release (reply->al);
  xzero (*reply);
}

/* Format a c-ares name for text/dns. c-ares already escapes special bytes,
   except spaces, and ignores the final root dot. */
static char *
dns_name_to_text (const char *name)
{
  char *text = xmalloc (strlen (name) * 4 + 2);
  char *p = text;

  for (; *name; name++)
    if (*name == ' ')
      {
        memcpy (p, "\\032", 4);
        p += 4;
      }
    else
      *p++ = *name;
  *p++ = '.';
  *p = '\0';

  return text;
}

static int
dns_ipv6_family (void)
{
#ifdef AF_INET6
  return AF_INET6;
#else
  /* Use c-ares to handle IPv6 when AF_INET6 is not available. */
  struct ares_addr ipv6 = { .family = AF_UNSPEC };
  size_t length;
  ares_dns_pton ("::", &ipv6, &length);
  return ipv6.family;
#endif
}

static uint16_t
dns_get_u16 (const unsigned char *data)
{
  uint16_t value;
  memcpy (&value, data, sizeof (value));
  return ntohs (value);
}

static uint32_t
dns_get_u32 (const unsigned char *data)
{
  uint32_t value;
  memcpy (&value, data, sizeof (value));
  return ntohl (value);
}

/* For the legacy compression with pointers in RDATA, decompress these
   for text/dns writing to not lose any information. Not doing this could
   writing unresolved pointers. */
static unsigned char *
dns_expand_legacy_rdata (const struct dns_message *message, int type,
                         const unsigned char *rdata, size_t *length)
{
  size_t pos;

  /* Two consecutive pointer for PX. */
  int names = type == WGET_RR_PX ? 2 : 1;

  /* Get the position the legacy pointer should be at. */
  switch (type)
    {
    case WGET_RR_PX:
    case WGET_RR_AFSDB:
    case WGET_RR_RT:
      pos = 2;
      break;
    case WGET_RR_SIG:
      pos = 18;
      break;
    case WGET_RR_NXT:
      pos = 0;
      break;
    case WGET_RR_SRV:
      pos = 6;
      break;
    case WGET_RR_NAPTR:
      pos = 4;
      /* Skip three strings with a length prefix. */
      for (int i = 0; i < 3; i++)
        {
          if (pos >= *length)
            return NULL;
          pos += 1 + rdata[pos];
        }
      break;
    default:
      return NULL;
    }
  if (pos >= *length)
    return NULL;

  /* A DNS name uses a maximum of 255 bytes when expanded. */
  unsigned char *expanded = xmalloc (*length + names * 255);
  size_t used = pos;

  /* Copy RDATA before pointer. */
  memcpy (expanded, rdata, pos);

  for (int i = 0; i < names; i++)
    {
      const unsigned char *label = rdata + pos;
      long consumed;

      /* Check the name and get the number of bytes it occupies in RDATA. */
      if (pos >= *length
          /* Do not resolve to string using ares_expand_name, since we want the
             raw bytes instead. */
          || ares_expand_name (label, message->wire, (int) message->length,
                               NULL, &consumed) != ARES_SUCCESS
          || (size_t) consumed > *length - pos)
        goto invalid;
      pos += consumed;

      /* Find and copy the string. */
      size_t start = used;
      while (*label)
        {
          if (*label >= 0xc0)
            {
              /* The DNS pointer is 0xc0 with the offset. */
              size_t offset = dns_get_u16 (label) - 0xc000;
              label = message->wire + offset;
            }
          else
            {
              size_t size = 1 + *label;

              if (used - start + size >= 255)
                goto invalid;

              memcpy (expanded + used, label, size);
              used += size;
              label += size;
            }
        }
      expanded[used++] = 0;
    }

  /* Only SIG and NXT have more data after the names. */
  if (pos != *length && type != WGET_RR_SIG && type != WGET_RR_NXT)
    goto invalid;

  memcpy (expanded + used, rdata + pos, *length - pos);
  *length = used + (*length - pos);

  return expanded;

invalid:
  xfree (expanded);
  return NULL;
}

/* Skip one label in a dotted escaped name. */
static const char *
dns_next_label (const char *name)
{
  while (*name && *name != '.')
    {
      if (*name == '\\' && name[1])
        name++;
      name++;
    }

  return *name ? name + 1 : name;
}

/* Convert data to readable text. TXT RDATA contains multiple strings which
   are separated with space and quoted as "...". */
static char *
dns_escape_text (const unsigned char *data, size_t length,
                 bool txt_record, bool escape_quotes)
{
  char *text = xmalloc (length * 4 + 1);
  char *p = text;

  for (size_t pos = 0; pos < length; )
    {
      size_t end = length;

      if (txt_record)
        {
          size_t count = data[pos++];
          if (count > length - pos)
            {
              xfree (text);
              return NULL;
            }
          end = pos + count;
          if (p != text)
            *p++ = ' ';
          *p++ = '"';
        }

      while (pos < end)
        {
          unsigned char c = data[pos++];
          if (c_isprint (c) || (!txt_record && c == '\t'))
            {
              if (c == '\\' || (escape_quotes && c == '"'))
                *p++ = '\\';
              *p++ = c;
            }
          else
            {
              snprintf (p, 5, "\\%03u", (unsigned int) c);
              p += 4;
            }
        }

      if (txt_record)
        *p++ = '"';
    }

  *p = '\0';

  return text;
}

/* Collect resource records, EDNS options, and trailing bytes for text/dns. */
static bool
dns_parse_records (struct dns_message *reply)
{
  const unsigned char *message = reply->wire;
  size_t message_length = reply->length;
  int rr_counts[] = {
    [WGET_SECTION_ANSWER] = reply->answer_count,
    [WGET_SECTION_AUTHORITY] = reply->authority_count,
    [WGET_SECTION_ADDITIONAL] = reply->additional_count
  };
  int total_rr_count = reply->answer_count + reply->authority_count
                       + reply->additional_count;
  long name_length;

  /* The question is already in the reply, so skip encoded NAME, TYPE, CLASS. */
  size_t pos = 12;
  if (ares_expand_name (message + pos, message, (int) message_length,
                        NULL, &name_length) != ARES_SUCCESS)
    return false;
  pos += (size_t) name_length + 4;

  if (total_rr_count > 0)
    reply->text_records = xnew_array (struct dns_text_record, total_rr_count);

  for (int section = 0; section < countof (rr_counts); section++)
    for (int i = 0; i < rr_counts[section]; i++)
      {
        struct dns_text_record *text_record;
        int type;
        int class;
        uint32_t ttl;
        const unsigned char *rdata;
        size_t rdata_length;
        unsigned short value;
        uint32_t ttl_value;
        char *name = NULL;

        /* Read the name of the record. */
        if (ares_expand_name (message + pos, message,
                              (int) message_length, &name,
                              &name_length) != ARES_SUCCESS)
          {
            ares_free_string (name);
            return false;
          }
        pos += (size_t) name_length;

        /* RDATA follows after TYPE, CLASS, TTL and RDATA length. */
        memcpy (&value, message + pos, sizeof (value));
        type = ntohs (value);
        memcpy (&value, message + pos + 2, sizeof (value));
        class = ntohs (value);
        memcpy (&ttl_value, message + pos + 4, sizeof (ttl_value));
        ttl = ntohl (ttl_value);
        memcpy (&value, message + pos + 8, sizeof (value));
        rdata_length = ntohs (value);
        rdata = message + pos + 10;
        pos += 10 + rdata_length;

        if (type == WGET_RR_OPT && section == WGET_SECTION_ADDITIONAL
            && *name == '\0' && !reply->opt.record)
          {
            /* Type OPT is not a true DNS resource record. */
            reply->opt.record = ares_dns_record_rr_get_const (reply->record,
                                                              ARES_SECTION_ADDITIONAL, i);
            reply->opt.udp_payload_size = class;
            reply->opt.extended_rcode = ttl >> 24;
            reply->opt.version = (ttl >> 16) & 0xff;
            reply->opt.flags = ttl & 0xffff;

            ares_free_string (name);
            continue;
          }

        text_record = &reply->text_records[reply->text_record_count++];
        text_record->name = dns_name_to_text (name);
        text_record->section = section;
        text_record->ttl = ttl;
        text_record->class = class;
        text_record->type = type;
        text_record->rdata = rdata;
        text_record->rdata_length = rdata_length;
        ares_free_string (name);
      }

  if (pos < message_length)
    {
      reply->trailing_data = message + pos;
      reply->trailing_length = message_length - pos;
    }

  return true;
}

/* Parse the DNS header and question. */
static bool
dns_parse_message (const unsigned char *message, size_t message_length,
                   struct dns_message *reply)
{
  ares_dns_record_t *record = NULL;
  ares_dns_rec_type_t qtype;
  unsigned short count_value;

  xzero (*reply);
  if (ares_dns_parse (message, message_length, 0, &record) != ARES_SUCCESS)
    return false;

  reply->record = record;
  if (ares_dns_record_query_cnt (record) != 1
      || ares_dns_record_query_get (record, 0, &reply->host, &qtype,
                                    &reply->query_class) != ARES_SUCCESS)
    goto out;

  if (qtype == ARES_REC_TYPE_A)
    reply->family = AF_INET;
#ifdef ENABLE_IPV6
  else if (qtype == ARES_REC_TYPE_AAAA)
    reply->family = AF_INET6;
#endif
  else
    goto out;

  reply->wire = message;
  reply->length = message_length;
  reply->id = (int) ares_dns_record_get_id (record);
  reply->opcode = ares_dns_record_get_opcode (record);
  reply->rcode = ares_dns_record_get_rcode (record);
  reply->flags = (int) ares_dns_record_get_flags (record);

  memcpy (&reply->raw_flags, message + 2, sizeof (reply->raw_flags));
  reply->raw_flags = ntohs (reply->raw_flags);
  memcpy (&count_value, message + 4, sizeof (count_value));
  reply->query_count = ntohs (count_value);
  memcpy (&count_value, message + 6, sizeof (count_value));
  reply->answer_count = ntohs (count_value);
  memcpy (&count_value, message + 8, sizeof (count_value));
  reply->authority_count = ntohs (count_value);
  memcpy (&count_value, message + 10, sizeof (count_value));
  reply->additional_count = ntohs (count_value);

  return true;

out:
  dns_message_release (reply);
  return false;
}

/* Parse the reply and verify the DNS ID, opcode and question with the request. */
bool
dns_parse_matching_reply (const unsigned char *request, size_t request_length,
                          const unsigned char *response, size_t response_length,
                          struct dns_message *reply)
{
  ares_dns_record_t *request_record = NULL;
  const char *request_host;
  ares_dns_rec_type_t request_qtype;
  ares_dns_class_t request_qclass;
  bool ret;

  if (!dns_parse_message (response, response_length, reply))
    return false;

  ret = (reply->flags & ARES_FLAG_QR)
    && ares_dns_parse (request, request_length, 0, &request_record) == ARES_SUCCESS
    && ares_dns_record_get_id (request_record) == reply->id
    && ares_dns_record_get_opcode (request_record) == reply->opcode
    && ares_dns_record_query_get (request_record, 0, &request_host,
                                  &request_qtype, &request_qclass) == ARES_SUCCESS
    && (request_cookie != COOKIE_FIXED
        || dns_fixed_cookie_matches (request_record, reply->record))
    && c_strcasecmp (request_host, reply->host) == 0
    && request_qclass == reply->query_class
    && request_qtype == (reply->family == AF_INET ? ARES_REC_TYPE_A
                                                  : ARES_REC_TYPE_AAAA);

  if (ret)
    reply->retry_without_edns = ares_dns_edns_rejected (request_record, reply->record);
  else
    dns_message_release (reply);

  ares_dns_record_destroy (request_record);
  return ret;
}

/* Return the DNS URI for the DNS message and resolver endpoint. */
static char *
dns_warc_uri (const struct dns_message *message, const struct dns_warc_context *warc)
{
  const char *authority_host;
  char *authority;
  char *dns_url;

  if (warc->transport == DNS_RAW)
    authority_host = print_address (warc->ip);
  else
    authority_host = warc->authority.host;

  /* A dns: URI has default port 53. Record the endpoint port for DoH and
     DoT, including their own usual ports. */
  authority = aprintf (strchr (authority_host, ':') ? "[%s]" : "%s",
                       authority_host);
  if (warc->transport != DNS_RAW || warc->authority.port != 53)
    {
      char *authority_with_port = aprintf ("%s:%d", authority, warc->authority.port);
      xfree (authority);
      authority = authority_with_port;
    }

  dns_url = aprintf ("dns://%s/%s?TYPE=%s", authority, message->host,
                     message->family == AF_INET ? "A" : "AAAA");
  xfree (authority);
  return dns_url;
}

/* Write a DNS message as text/dns, with a prefix `; ` before each line for
   the request part.

   Next to the DNS resource records, comments are stored documenting HEADER,
   flags, and the OPT information. The format this is written in is based on
   `dig` for the largest part, but has several additions and changes. */
static bool
dns_write_text (FILE *warc_tmp, const struct dns_message *reply,
                const struct dns_message *query, const struct dns_warc_context *warc)
{
  bool is_response = (reply->raw_flags & WGET_DNS_QR) != 0;
  const char *prefix = is_response ? "" : "; ";

  int opcode = (reply->raw_flags >> 11) & 0x0f;
  int rcode = (reply->opt.extended_rcode << 4) | (reply->raw_flags & 0x0f);
  char opcode_buf[16];
  char rcode_buf[16];

  const char *opcode_name = dns_code_to_text (dns_opcodes, opcode, "OPCODE", opcode_buf);
  const char *rcode_name = dns_code_to_text (dns_rcodes, rcode, "RCODE", rcode_buf);

  /* Write headers information, including flags and number of records
     per section. */
  if (fprintf (warc_tmp, "%s;; ->>HEADER<<- opcode: %s, status: %s, id: %d\n",
               prefix, opcode_name, rcode_name, reply->id) < 0)
    return false;

  if (fprintf (warc_tmp, "%s;; flags:%s%s%s%s%s%s%s%s; "
               "QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
               prefix,
               is_response ? " qr" : "",
               reply->raw_flags & WGET_DNS_AA ? " aa" : "",
               reply->raw_flags & WGET_DNS_TC ? " tc" : "",
               reply->raw_flags & WGET_DNS_RD ? " rd" : "",
               reply->raw_flags & WGET_DNS_RA ? " ra" : "",
               reply->raw_flags & WGET_DNS_AD ? " ad" : "",
               reply->raw_flags & WGET_DNS_CD ? " cd" : "",
               reply->raw_flags & WGET_DNS_Z ? "; MBZ: 0x4" : "",
               reply->query_count,
               reply->answer_count,
               reply->authority_count,
               reply->additional_count) < 0)
    return false;

  /* Write OPT EDNS data including `ext-rcode`, and EDE and EDE-related OPT
     information fields. */
  if (reply->opt.record)
    {
      char flags_buf[32] = ";";

      if (fprintf (warc_tmp, "%s\n%s;; OPT PSEUDOSECTION:\n", prefix, prefix) < 0)
        return false;

      /* Preserve flags whose names are not known. */
      unsigned int mbz = reply->opt.flags
                         & ~(WGET_EDNS_DO | WGET_EDNS_CO | WGET_EDNS_DE);
      if (mbz)
        snprintf (flags_buf, sizeof (flags_buf), "; MBZ: 0x%04x,", mbz);
      if (fprintf (warc_tmp,
                   "%s; EDNS: version: %d, flags:%s%s%s%s udp: %d; ext-rcode: %d\n",
                   prefix,
                   reply->opt.version,
                   reply->opt.flags & WGET_EDNS_DO ? " do" : "",
                   reply->opt.flags & WGET_EDNS_CO ? " co" : "",
                   reply->opt.flags & WGET_EDNS_DE ? " de" : "",
                   flags_buf,
                   reply->opt.udp_payload_size,
                   reply->opt.extended_rcode) < 0)
        return false;

      size_t count = ares_dns_rr_get_opt_cnt (reply->opt.record, ARES_RR_OPT_OPTIONS);
      for (size_t i = 0; i < count; i++)
        {
          const unsigned char *data;
          size_t length;
          unsigned short code = ares_dns_rr_get_opt (reply->opt.record, ARES_RR_OPT_OPTIONS,
                                                     i, &data, &length);
          char *description = NULL;
          const char *cookie_status = "";

          char option_buf[16];
          const char *option_name = dns_code_to_text (edns_options, code, "OPT=", option_buf);

          if (fprintf (warc_tmp, "%s; %s:", prefix, option_name) < 0)
            return false;

          switch (code)
            {
            case WGET_EDNS_CLIENT_SUBNET:
              {
                if (length < 4)
                  goto hex_option;

                unsigned int family = dns_get_u16 (data);
                if (family != WGET_ECS_IPV4 && family != WGET_ECS_IPV6)
                  goto hex_option;

                unsigned int source = data[2];
                unsigned int scope = data[3];
                unsigned int max_prefix = family == WGET_ECS_IPV4 ? 32 : 128;
                if (source > max_prefix || scope > max_prefix)
                  goto hex_option;

                size_t bytes = (source + 7) / 8;
                if (length != 4 + bytes)
                  goto hex_option;

                /* Any bits after the prefix in the last byte must be zero. */
                unsigned int used_bits = source % 8;
                if (used_bits && (data[length - 1] & (0xff >> used_bits)))
                  goto hex_option;

                unsigned char address[16] = { 0 };
                char text[64];
                memcpy (address, data + 4, bytes);

                if (!ares_inet_ntop (family == WGET_ECS_IPV4 ? AF_INET : dns_ipv6_family (),
                                     address, text, sizeof (text)))
                  goto hex_option;

                if (fprintf (warc_tmp, " %s/%u/%u\n", text, source, scope) < 0)
                  return false;
              }
              break;
            case WGET_EDNS_EXPIRE:
              {
                static const struct {
                  unsigned long seconds;
                  const char *name;
                } units[] = {
                  { 604800, "week" },
                  { 86400, "day" },
                  { 3600, "hour" },
                  { 60, "minute" },
                  { 1, "second" }
                };

                if (length != 4)
                  goto hex_option;

                unsigned long seconds = dns_get_u32 (data);
                unsigned long remaining = seconds;
                const char *sep = "";

                if (fprintf (warc_tmp, " %lu (", seconds) < 0)
                  return false;

                for (size_t j = 0; j < countof (units); j++)
                  {
                    unsigned long n = remaining / units[j].seconds;

                    if (!n && (seconds || units[j].seconds != 1))
                      continue;

                    if (fprintf (warc_tmp, "%s%lu %s%s", sep,
                                 n, units[j].name, n == 1 ? "" : "s") < 0)
                      return false;

                    remaining %= units[j].seconds;
                    sep = " ";
                  }

                if (fputs (")\n", warc_tmp) == EOF)
                  return false;
              }
              break;
            case WGET_EDNS_COOKIE:
              if (query && query->opt.record)
                {
                  /* Compare the first COOKIEs on request and response sides. */
                  const unsigned char *sent;
                  size_t sent_length;
                  if (ares_dns_rr_get_opt_byid (query->opt.record, ARES_RR_OPT_OPTIONS,
                                                WGET_EDNS_COOKIE, &sent, &sent_length))
                    {
                      cookie_status = " (bad)";
                      if (sent_length >= 8 && length >= 8 && memcmp (sent, data, 8) == 0)
                        {
                          if (length == 8)
                            cookie_status = " (echoed)";
                          else if (length >= 16 && length <= 40)
                            cookie_status = " (good)";
                        }
                    }
                  query = NULL;
                }
              goto hex_option;
            case WGET_EDNS_TCP_KEEPALIVE:
              {
                unsigned int timeout;

                if (length != 2)
                  goto hex_option;

                timeout = dns_get_u16 (data);

                /* Timeout is in 100 millisecond units. */
                if (fprintf (warc_tmp, " %u.%u secs\n", timeout / 10, timeout % 10) < 0)
                  return false;
              }
              break;
            case WGET_EDNS_PADDING:
              /* Write padding out too. */
              if (length > 0
                  && fprintf (warc_tmp, " (%zu bytes)", length) < 0)
                return false;
              goto hex_option;
            case WGET_EDNS_CHAIN:
            case WGET_EDNS_REPORT_CHANNEL:
              /* Check if there is something to decode. */
              if (length && (code == WGET_EDNS_CHAIN || data[0]))
                {
                  char *name = NULL;
                  long used;

                  if (ares_expand_name (data, data, (int) MIN (length, 255),
                                        &name, &used) == ARES_SUCCESS
                      && (size_t) used == length)
                    description = dns_name_to_text (name);

                  ares_free_string (name);
                }
              goto hex_option;
            case WGET_EDNS_ZONEVERSION:
              if (length == 6 && data[1] == WGET_ZONEVERSION_SOA_SERIAL)
                {
                  const char *qname = reply->host;
                  size_t labels = 0;

                  /* Count the labels in dotted qname. */
                  for (const char *p = qname; *p; p = dns_next_label (p))
                    labels++;

                  if (data[0] <= labels)
                    {
                      for (; labels > data[0]; labels--)
                        qname = dns_next_label (qname);

                      const char *type_name = dns_code_name (zoneversion_types, data[1]);
                      unsigned long serial = dns_get_u32 (&data[2]);
                      char *zone = dns_name_to_text (qname);
                      description = aprintf ("%s: %lu (%s)", type_name, serial, zone);
                      xfree (zone);
                    }
                }
              goto hex_option;
            case WGET_EDNS_EDE:
              {
                int info_code;
                const char *info;
                char *text;

                if (length < 2)
                  goto hex_option;

                info_code = dns_get_u16 (data);
                info = dns_code_name (ede_codes, info_code);
                text = dns_escape_text (data + 2, length - 2, false, false);
                if (fprintf (warc_tmp, " %d%s%s%s%s%s%s\n",
                             info_code,
                             info ? " (" : "",
                             info ? info : "",
                             info ? ")" : "",
                             length > 2 ? ": (" : "",
                             text,
                             length > 2 ? ")" : "") < 0)
                  {
                    xfree (text);
                    return false;
                  }
                xfree (text);
              }
              break;
            case WGET_EDNS_EDE_EXTRA_TEXT_LANGUAGE:
            case WGET_EDNS_FILTERING_CONTACT:
            case WGET_EDNS_FILTERING_ORGANIZATION:
            case WGET_EDNS_FILTERING_DB:
              {
                char *text;

                text = dns_escape_text (data, length, false, true);
                if (fprintf (warc_tmp, "%s%s%s\n",
                             length > 0 ? " \"" : "",
                             text,
                             length > 0 ? "\"" : "") < 0)
                  {
                    xfree (text);
                    return false;
                  }
                xfree (text);
              }
              break;
            default:
            hex_option:
              {
                /* Preserve any other options or options that could not
                   be processed in hex form. */
                bool cookie = code == WGET_EDNS_COOKIE;
                char *hex = xmalloc (length * (cookie ? 2 : 3) + 1);
                char *p = hex;

                if (!cookie && !description && length > 0)
                  description = dns_escape_text (data, length, false, true);

                for (size_t j = 0; j < length; j++)
                  {
                    if (!cookie && j > 0)
                      *p++ = ' ';
                    wg_hex_to_string (p, (const char *) data + j, 1);
                    p += 2;
                  }

                *p = '\0';

                if (fprintf (warc_tmp, "%s%s%s%s%s\n",
                             length > 0 ? " " : "",
                             hex,
                             description ? " (\"" : "",
                             description ? description : "",
                             description ? "\")" : cookie_status) < 0)
                  {
                    xfree (description);
                    xfree (hex);
                    return false;
                  }
                xfree (description);
                xfree (hex);
              }
              break;
            }
        }
    }

  /* Write the question. */
  char *query_name = dns_name_to_text (reply->host);
  char class_buf[16];
  const char *query_class = dns_code_to_text (dns_classes, reply->query_class,
                                              "CLASS", class_buf);

  if ((!reply->opt.record && fprintf (warc_tmp, "%s\n", prefix) < 0)
      || fprintf (warc_tmp, "%s;; QUESTION SECTION:\n", prefix) < 0
      || fprintf (warc_tmp, "%s;%s\t%s\t%s\n", prefix,
                  query_name,
                  query_class,
                  reply->family == AF_INET ? "A" : "AAAA") < 0)
    {
      xfree (query_name);
      return false;
    }
  xfree (query_name);

  int current_section = -1;

  /* Write the DNS resource records. */
  for (int i = 0; i < reply->text_record_count; i++)
    {
      const struct dns_text_record *record = &reply->text_records[i];
      const unsigned char *rdata = record->rdata;
      size_t rdata_length = record->rdata_length;
      int type = record->type;
      char *data = NULL;
      char type_buf[16];
      const char *class = dns_code_to_text (dns_classes, record->class, "CLASS", class_buf);
      const char *type_name = dns_code_to_text (dns_types, type, "TYPE", type_buf);

      /* The DNS resource records belong to one of three sections. The name
         of a section is printed once between the resource records that it
         contains, and the section name is not printed if no resource records
         were found for it.

         One note is that the ADDITIONAL section may have been previously
         noted as containing one resource record. This is the pseudo-record
         OPT and is not a real resource record, and instead formatted and
         printed earlier in the `OPT PSEUDOSECTION`. */
      if ((int) record->section != current_section)
        {
          if (fprintf (warc_tmp, "%s\n%s;; %s SECTION:\n", prefix, prefix,
                       section_names[record->section]) < 0)
            return false;
          current_section = record->section;
        }

      switch (type)
        {
        case WGET_RR_CNAME:
        case WGET_RR_NS:
        case WGET_RR_PTR:
        case WGET_RR_MX:
        case WGET_RR_MD:
        case WGET_RR_MF:
        case WGET_RR_MB:
        case WGET_RR_MG:
        case WGET_RR_MR:
        case WGET_RR_DNAME:
          {
            char *rdata_name = NULL;
            long name_length;
            size_t name_offset = type == WGET_RR_MX ? 2 : 0;

            if (name_offset >= rdata_length
                || ares_expand_name (rdata + name_offset, reply->wire,
                                     (int) reply->length,
                                     &rdata_name, &name_length) != ARES_SUCCESS
                || name_offset + (size_t) name_length != rdata_length)
              {
                ares_free_string (rdata_name);
                return false;
              }

            char *name_text = dns_name_to_text (rdata_name);
            ares_free_string (rdata_name);
            if (type == WGET_RR_MX)
              {
                unsigned int preference = dns_get_u16 (rdata);
                data = aprintf ("%u %s", preference, name_text);
                xfree (name_text);
              }
            else
              data = name_text;
          }

          if (data == NULL)
            goto hex_rdata;
          break;
        case WGET_RR_SOA:
        case WGET_RR_MINFO:
        case WGET_RR_RP:
          {
            char *first_name = NULL;
            char *second_name = NULL;
            char *first_name_text;
            char *second_name_text;
            long first_name_length;
            long second_name_length;

            /* SOA, MINFO and RP each start with two names. */
            if (ares_expand_name (rdata, reply->wire, (int) reply->length,
                                  &first_name, &first_name_length) != ARES_SUCCESS
                || ares_expand_name (rdata + (size_t) first_name_length,
                                     reply->wire, (int) reply->length,
                                     &second_name, &second_name_length) != ARES_SUCCESS
                || (size_t) first_name_length + (size_t) second_name_length
                   + (type == WGET_RR_SOA ? 20 : 0)
                   != rdata_length)
              {
                ares_free_string (first_name);
                ares_free_string (second_name);
                if (type == WGET_RR_RP)
                  goto hex_rdata;
                return false;
              }

            first_name_text = dns_name_to_text (first_name);
            second_name_text = dns_name_to_text (second_name);
            if (type == WGET_RR_SOA)
              {
                unsigned long soa[5];
                const unsigned char *numbers = rdata + first_name_length + second_name_length;

                /* Extract the five 4-byte numbers belonging to SOA. */
                for (int j = 0; j < countof (soa); j++)
                  soa[j] = dns_get_u32 (numbers + j * 4);

                data = aprintf ("%s %s %lu %lu %lu %lu %lu",
                                first_name_text, second_name_text,
                                soa[0], soa[1], soa[2], soa[3], soa[4]);
              }
            else
              data = aprintf ("%s %s", first_name_text, second_name_text);
            xfree (first_name_text);
            xfree (second_name_text);
            ares_free_string (first_name);
            ares_free_string (second_name);
          }
          if (data == NULL)
            goto hex_rdata;
          break;
        case WGET_RR_A:
        case WGET_RR_AAAA:
          if (type == WGET_RR_A && record->class == WGET_CLASS_CH)
            {
              /* Contains a 16 bit address after the domain. */
              char *target = NULL;
              long name_length;

              if (rdata_length > 2
                  && ares_expand_name (rdata, reply->wire, (int) reply->length,
                                       &target, &name_length) == ARES_SUCCESS
                  && (size_t) name_length == rdata_length - 2)
                {
                  char *domain = dns_name_to_text (target);
                  data = aprintf ("%s %o", domain, (unsigned) dns_get_u16 (rdata + name_length));
                  xfree (domain);
                }

              ares_free_string (target);
            }
          else if (record->class == WGET_CLASS_IN)
            {
              char address[64];
              int family;
              size_t address_length;

              if (type == WGET_RR_A)
                {
                  family = AF_INET;
                  address_length = 4;
                }
              else
                {
                  family = dns_ipv6_family ();
                  address_length = 16;
                }

              if (rdata_length != address_length)
                {
#ifndef ENABLE_IPV6
                  if (type == WGET_RR_AAAA)
                    goto hex_rdata;
#endif
                  return false;
                }

              if (ares_inet_ntop (family, rdata, address, sizeof (address)))
                data = xstrdup (address);
            }
          if (data == NULL)
            goto hex_rdata;
          break;
        case WGET_RR_TXT:
          if (rdata_length)
            data = dns_escape_text (rdata, rdata_length, true, true);
          if (data == NULL)
            goto hex_rdata;
          break;
        default:
        hex_rdata:
          {
            /* Check if any legacy expansions need to be done. */
            unsigned char *expanded = dns_expand_legacy_rdata (reply, type, rdata,
                                                               &rdata_length);
            if (expanded)
              rdata = expanded;
            char *hex = xmalloc (rdata_length * 2 + 1);

            /* Finally keep any unknown RDATA or RADAT that could not be
               handled as hex data. */
            wg_hex_to_string (hex, (const char *) rdata, rdata_length);
            data = rdata_length
                   ? aprintf ("\\# %zu %s", rdata_length, hex)
                   : xstrdup ("\\# 0");
            xfree (hex);
            xfree (expanded);
          }
          break;
        }

      const char *note = "";
      if (type == WGET_RR_OPT && record->section != WGET_SECTION_ADDITIONAL)
        note = "; Misplaced OPT: ";
      int written = fprintf (warc_tmp, "%s%s%s\t%s\t%s\t%s\t%s\n", prefix,
                             note,
                             record->name,
                             number_to_static_string (record->ttl),
                             class,
                             type_name,
                             data);
      xfree (data);
      if (written < 0)
        return false;
    }

  if (fprintf (warc_tmp, "%s\n", prefix) < 0)
    return false;

  if (reply->trailing_length)
    {
      /* Write any remaining trailing bytes as hex string. */
      char *hex = xmalloc (2 * reply->trailing_length + 1);

      wg_hex_to_string (hex, (const char *) reply->trailing_data, reply->trailing_length);
      int written = fprintf (warc_tmp, "%s;; Trailing bytes: %zu (%s)\n", prefix,
                             reply->trailing_length,
                             hex);
      xfree (hex);
      if (written < 0)
        return false;
    }

  if (is_response)
    {
      const char *peer = warc->ip ? print_address (warc->ip) : "unknown";
      const char *server = warc->authority.host;
      const char *transport;
      const char *method_suffix = "";
      char *url = NULL;
      wgint query_msec = (wgint) (ptimer_read (warc->timing.timer) * 1000);

      if (fprintf (warc_tmp, ";; Query time: %s msec\n",
                   number_to_static_string (query_msec)) < 0)
        return false;

      if (warc->transport == DNS_DOH)
        {
          url = url_string (warc->doh_url, URL_AUTH_HIDE);
          server = url;
          transport = warc->doh_url->scheme == SCHEME_HTTP ? "HTTP" : "HTTPS";
          if (strcmp (opt.doh_method, "GET") == 0)
            method_suffix = "-GET";
        }
      else if (warc->transport == DNS_DOT)
        transport = "TLS";
      else
        {
          server = peer;
          transport = strcmp (warc->protocol[0], "tcp") == 0 ? "TCP" : "UDP";
        }

      int written = fprintf (warc_tmp, ";; SERVER: %s#%d(%s) (%s%s)\n",
                             peer,
                             warc->authority.port,
                             escnonprint_uri (server),
                             transport,
                             method_suffix);

      xfree (url);
      if (written < 0)
        return false;
    }

  time_t when = is_response ? warc->timing.received : warc->timing.sent;
  const struct tm *utc = gmtime (&when);
  char date[128];

  if (utc == NULL
      || strftime (date, sizeof (date), "%a %b %d %H:%M:%S UTC %Y", utc) == 0)
    return false;

  if (fprintf (warc_tmp, "%s;; WHEN: %s\n", prefix, date) < 0
      || fprintf (warc_tmp, "%s;; DNS message size: %zu bytes\n",
                  prefix, reply->length) < 0)
    return false;

  return true;
}

static FILE *
dns_packet_file (const unsigned char *packet, size_t length)
{
  FILE *fp = warc_tempfile ();

  if (fp == NULL)
    return NULL;

  if (fwrite (packet, 1, length, fp) != length)
    {
      fclose (fp);
      return NULL;
    }

  return fp;
}

static bool
dns_flush_tempfile (FILE **fp)
{
  if (fflush (*fp) == 0 && !ferror (*fp))
    return true;
  fclose (*fp);
  *fp = NULL;
  return false;
}

static bool
warc_write_dns_resource_record (struct dns_message *reply, struct dns_warc_context *warc,
                                const char *concurrent_to_id,
                                const unsigned char *request, size_t request_length,
                                char *resource_id)
{
  FILE *warc_tmp = NULL;
  char *dns_url = NULL;
  const char *warc_protocol[] = {
    "dns",
    warc->protocol[0],
    warc->protocol[1],
    NULL
  };
  struct dns_message query = {0};
  bool ret = true;

  warc_tmp = warc_tempfile ();
  if (warc_tmp == NULL)
    return false;

  dns_url = dns_warc_uri (reply, warc);

  if (!dns_parse_records (reply)
      || !dns_parse_message (request, request_length, &query)
      || !dns_parse_records (&query)
      || !dns_write_text (warc_tmp, reply, &query, warc)
      || fprintf (warc_tmp, "\n;; REQUEST:\n") < 0
      || !dns_write_text (warc_tmp, &query, NULL, warc)
      || !dns_flush_tempfile (&warc_tmp))
    {
      ret = false;
      goto out;
    }

  warc_uuid_str (resource_id, 48);
  ret = warc_write_resource_record (resource_id, dns_url, warc->timestamp_str,
                                    concurrent_to_id, warc->ip, "text/dns",
                                    warc_tmp, 0, warc_protocol, warc->cipher_name);
  warc_tmp = NULL;

out:
  dns_message_release (&query);
  if (warc_tmp != NULL)
    fclose (warc_tmp);
  xfree (dns_url);
  return ret;
}

/* Write a request that was fully sent out. Store the UUID for later re-use. */
bool
warc_write_dns_request (struct dns_warc_context *warc, const unsigned char *request,
                        size_t length)
{
  bool doh = warc->transport == DNS_DOH;
  const char *protocol[] = {
    doh ? REQUEST_PROTOCOL : "dns",
    warc->protocol[doh ? 1 : 0],
    NULL
  };

  if (!doh)
    {
      struct dns_message question;
      if (!dns_parse_message (request, length, &question))
        return false;
      warc->request.url = dns_warc_uri (&question, warc);
      dns_message_release (&question);
      warc->request.tmp = dns_packet_file (request, length);
    }

  if (!warc->request.tmp || !dns_flush_tempfile (&warc->request.tmp))
    return false;

  warc_uuid_str (warc->request_uuid, sizeof (warc->request_uuid));
  bool ret = warc_write_request_record (warc->request.url, warc->timestamp_str,
                                        warc->request_uuid, warc->resolver_record_id,
                                        warc->ip, warc->request.tmp,
                                        warc->request.payload_offset,
                                        doh ? NULL : "application/dns-message",
                                        protocol, warc->cipher_name);

  warc->request.tmp = NULL;
  return ret;
}

/* A complete DoH HTTP request can be archived even without a matching DNS
   reply. Only a matching DNS reply can write a text/dns record. */
bool
warc_write_dns_reply (struct dns_message *reply, struct dns_warc_context *warc,
                      const unsigned char *request, size_t request_length,
                      const char *content_type, int status_code, char *source_id)
{
  char response_id[48];
  char *raw_id = NULL;

  if (opt.warc_dns_request_response)
    {
      bool doh = warc->transport == DNS_DOH;
      const char *protocol[] = {
        "dns",
        warc->protocol[0],
        NULL
      };
      char *digest = doh ? warc->response.payload_digest : NULL;

      if (!doh)
        warc->response.tmp = dns_packet_file (reply->wire, reply->length);
      if (!warc->response.tmp || !dns_flush_tempfile (&warc->response.tmp))
        return false;

      raw_id = opt.warc_dns_resource ? response_id : source_id;

      warc_uuid_str (raw_id, 48);
      bool ret = warc_write_response_record (warc->request.url, warc->timestamp_str,
                                             warc->request_uuid, warc->ip,
                                             warc->response.tmp,
                                             warc->response.payload_offset,
                                             content_type, status_code,
                                             NULL, digest,
                                             warc->response.encoded ? NULL : digest,
                                             doh ? NULL : "application/dns-message",
                                             doh ? warc->protocol : protocol,
                                             warc->cipher_name, raw_id);

      warc->response.tmp = NULL;
      if (!ret)
        return false;
    }

  if (reply && opt.warc_dns_resource)
    return warc_write_dns_resource_record (reply, warc,
                                           raw_id ? raw_id : warc->resolver_record_id,
                                           request, request_length, source_id);
  return true;
}

#endif /* HAVE_LIBCARES */

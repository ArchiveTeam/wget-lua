/* Host name resolution and matching.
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#ifndef WINDOWS
# include <sys/types.h>
# include <sys/socket.h>
# include <netinet/in.h>
# ifndef __BEOS__
#  include <arpa/inet.h>
# endif
# ifdef __VMS
#  include "vms_ip.h"
# else /* def __VMS */
#  include <netdb.h>
# endif /* def __VMS [else] */
# define SET_H_ERRNO(err) ((void)(h_errno = (err)))
#else  /* WINDOWS */
# include <winsock2.h>
# include <ws2tcpip.h>
# define SET_H_ERRNO(err) WSASetLastError (err)
#endif /* WINDOWS */

#ifdef HAVE_LIBCARES
# include <sys/select.h>
#endif
#include <errno.h>

#include "c-strcase.h"
#include "utils.h"
#include "host.h"
#include "dns.h"
#include "url.h"
#include "hash.h"
#include "ptimer.h"
#include "connect.h"
#include "luahooks.h"
#include "warc.h"
#ifdef HAVE_SSL
# include "ssl.h"
#endif

#ifndef NO_ADDRESS
# define NO_ADDRESS NO_DATA
#endif

#if !HAVE_DECL_H_ERRNO && !defined(WINDOWS)
extern int h_errno;
#endif

/* The following contains a list of reserved IP blocks/subnets according to
   - https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml
   - https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
 */
static struct reserved_subnet {
  const char *subnet;           /* the reserved block */
  const char *name;             /* descriptive name */
  const char *rfc;              /* RFC the reserved block originated from */
  bool terminated;              /* if the reservation is still active */
  /* N/A = -1; True = 1; False = 0; */
  int source;
  int destination;
  int forwardable;
  int global;
  int reserved_by_protocol;
} reserved_subnets[] = {
  { "0.0.0.0/8", "\"This network\"", "[RFC791], Section 3.2", false, 1, 0, 0, 0, 1 },
  { "0.0.0.0/32", "\"This host on this network\"", "[RFC1122], Section 3.2.1.3", false, 1, 0, 0, 0, 1 },
  { "10.0.0.0/8", "Private-Use", "[RFC1918]", false, 1, 1, 1, 0, 0 },
  { "100.64.0.0/10", "Shared Address Space", "[RFC6598]", false, 1, 1, 1, 0, 0 },
  { "127.0.0.0/8", "Loopback", "[RFC1122], Section 3.2.1.3", false, 0, 0, 0, 0, 1 },
  { "169.254.0.0/16", "Link Local", "[RFC3927]", false, 1, 1, 0, 0, 1 },
  { "172.16.0.0/12", "Private-Use", "[RFC1918]", false, 1, 1, 1, 0, 0 },
  { "192.0.0.0/24", "IETF Protocol Assignments", "[RFC6890], Section 2.1", false, 0, 0, 0, 0, 0 },
  { "192.0.0.0/29", "IPv4 Service Continuity Prefix", "[RFC7335]", false, 1, 1, 1, 0, 0 },
  { "192.0.0.8/32", "IPv4 dummy address", "[RFC7600]", false, 1, 0, 0, 0, 0 },
  { "192.0.0.9/32", "Port Control Protocol Anycast", "[RFC7723]", false, 1, 1, 1, 1, 0 },
  { "192.0.0.10/32", "Traversal Using Relays around NAT Anycast", "[RFC8155]", false, 1, 1, 1, 1, 0 },
  { "192.0.0.170/32", "NAT64/DNS64 Discovery", "[RFC8880][RFC7050], Section 2.2", false, 0, 0, 0, 0, 1 },
  { "192.0.0.171/32", "NAT64/DNS64 Discovery", "[RFC8880][RFC7050], Section 2.2", false, 0, 0, 0, 0, 1 },
  { "192.0.2.0/24", "Documentation (TEST-NET-1)", "[RFC5737]", false, 0, 0, 0, 0, 0 },
  { "192.31.196.0/24", "AS112-v4", "[RFC7535]", false, 1, 1, 1, 1, 0 },
  { "192.52.193.0/24", "AMT", "[RFC7450]", false, 1, 1, 1, 1, 0 },
  { "192.88.99.0/24", "Deprecated (6to4 Relay Anycast)", "[RFC7526]", true, 1, 1, 1, 1, 0 },
  { "192.88.99.2/32", "6a44-relay anycast address", "[RFC6751]", false, 1, 1, 1, 0, 0 },
  { "192.168.0.0/16", "Private-Use", "[RFC1918]", false, 1, 1, 1, 0, 0 },
  { "192.175.48.0/24", "Direct Delegation AS112 Service", "[RFC7534]", false, 1, 1, 1, 1, 0 },
  { "198.18.0.0/15", "Benchmarking", "[RFC2544]", false, 1, 1, 1, 0, 0 },
  { "198.51.100.0/24", "Documentation (TEST-NET-2)", "[RFC5737]", false, 0, 0, 0, 0, 0 },
  { "203.0.113.0/24", "Documentation (TEST-NET-3)", "[RFC5737]", false, 0, 0, 0, 0, 0 },
  { "240.0.0.0/4", "Reserved", "[RFC1112], Section 4", false, 0, 0, 0, 0, 1 },
  { "255.255.255.255/32", "Limited Broadcast", "[RFC8190][RFC919], Section 7", false, 0, 1, 0, 0, 1 },
#ifdef ENABLE_IPV6
  { "::1/128", "Loopback Address", "[RFC4291]", false, 0, 0, 0, 0, 1 },
  { "::/128", "Unspecified Address", "[RFC4291]", false, 1, 0, 0, 0, 1 },
  { "::ffff:0:0/96", "IPv4-mapped Address", "[RFC4291]", false, 0, 0, 0, 0, 1 },
  { "64:ff9b::/96", "IPv4-IPv6 Translat.", "[RFC6052]", false, 1, 1, 1, 1, 0 },
  { "64:ff9b:1::/48", "IPv4-IPv6 Translat.", "[RFC8215]", false, 1, 1, 1, 0, 0 },
  { "100::/64", "Discard-Only Address Block", "[RFC6666]", false, 1, 1, 1, 0, 0 },
  { "100:0:0:1::/64", "Dummy IPv6 Prefix", "[RFC9780]", false, 1, 0, 0, 0, 0 },
  { "2001::/23", "IETF Protocol Assignments", "[RFC2928]", false, 0, 0, 0, 0, 0 },
  { "2001::/32", "TEREDO", "[RFC4380][RFC8190]", false, 1, 1, 1, -1, 0 },
  { "2001:1::1/128", "Port Control Protocol Anycast", "[RFC7723]", false, 1, 1, 1, 1, 0 },
  { "2001:1::2/128", "Traversal Using Relays around NAT Anycast", "[RFC8155]", false, 1, 1, 1, 1, 0 },
  { "2001:1::3/128", "DNS-SD Service Registration Protocol Anycast", "[RFC9665]", false, 1, 1, 1, 1, 0 },
  { "2001:2::/48", "Benchmarking", "[RFC5180][RFC Errata 1752]", false, 1, 1, 1, 0, 0 },
  { "2001:3::/32", "AMT", "[RFC7450]", false, 1, 1, 1, 1, 0 },
  { "2001:4:112::/48", "AS112-v6", "[RFC7535]", false, 1, 1, 1, 1, 0 },
  { "2001:10::/28", "Deprecated (previously ORCHID)", "[RFC4843]", true, 0, 0, 0, 0, 0 },
  { "2001:20::/28", "ORCHIDv2", "[RFC7343]", false, 1, 1, 1, 1, 0 },
  { "2001:30::/28", "Drone Remote ID Protocol Entity Tags (DETs) Prefix", "[RFC9374]", false, 1, 1, 1, 1, 0 },
  { "2001:db8::/32", "Documentation", "[RFC3849]", false, 0, 0, 0, 0, 0 },
  { "2002::/16", "6to4", "[RFC3056]", false, 1, 1, 1, -1, 0 },
  { "2620:4f:8000::/48", "Direct Delegation AS112 Service", "[RFC7534]", false, 1, 1, 1, 1, 0 },
  { "3fff::/20", "Documentation", "[RFC9637]", false, 0, 0, 0, 0, 0 },
  { "5f00::/16", "Segment Routing (SRv6) SIDs", "[RFC9602]", false, 1, 1, 1, 0, 0 },
  { "fc00::/7", "Unique-Local", "[RFC4193][RFC8190]", false, 1, 1, 1, 0, 0 },
  { "fe80::/10", "Link-Local Unicast", "[RFC4291]", false, 1, 1, 0, 0, 1 }
#endif
};

/* Struct containing a subnet formed of the IP, mask, and in case of IPv4 the
   masked IP and shift for other IP. */

typedef struct {
  /* The mask for what bits to match. */
  int mask;
  /* Subnet start IP. */
  ip_address ip;
  /* The masked host byte order version of the IPv4 address. */
  uint32_t masked4;
  /* The shift to use on the other IPv4 address. */
  int mask_shift4;
} subnet;

/* Struct containing a list of subnets. */

typedef struct {
  int count;
  subnet *subnets;
} subnets_list;

/* The reserved or user set accepted/preferred/deferred/rejected subnets. */
static subnets_list *reserved_subnets_list = NULL;
static subnets_list *accepted_subnets_list = NULL;
static subnets_list *preferred_subnets_list = NULL;
static subnets_list *deferred_subnets_list = NULL;
static subnets_list *rejected_subnets_list = NULL;

/* Lists of IP addresses that result from running DNS queries.  See
   lookup_host for details.  */
struct address_entry {
  ip_address ip;
  /* Record ID of the WARC text/dns or raw DNS bytes record. */
  char dns_record_id[48];
};
struct address_list {
  int count;                    /* number of addresses */
  struct address_entry *entries;

  int faulty;                   /* number of addresses known not to work. */
  bool connected;               /* whether we were able to connect to
                                   one of the addresses in the list,
                                   at least once. */

  int refcount;                 /* reference count; when it drops to
                                   0, the entry is freed. */
};

/* Get the bounds of the address list.  */

void
address_list_get_bounds (const struct address_list *al, int *start, int *end)
{
  *start = al->faulty;
  *end   = al->count;
}

/* Return a pointer to the address at position POS.  */

const ip_address *
address_list_address_at (const struct address_list *al, int pos)
{
  assert (pos >= al->faulty && pos < al->count);
  return &al->entries[pos].ip;
}


const char *
address_list_dns_record_id_at (const struct address_list *al, int pos)
{
  assert (pos >= 0 && pos < al->count);
  /* The record ID has length 0 when the address has no DNS WARC record. */
  return al->entries[pos].dns_record_id;
}

static bool
ip_address_equal (const ip_address *a, const ip_address *b)
{
  if (a->family != b->family)
    return false;
  if (a->family == AF_INET)
    return a->data.d4.s_addr == b->data.d4.s_addr;
#ifdef ENABLE_IPV6
  if (a->family == AF_INET6)
    return
#ifdef HAVE_SOCKADDR_IN6_SCOPE_ID
      a->ipv6_scope == b->ipv6_scope &&
#endif
      IN6_ARE_ADDR_EQUAL (&a->data.d6, &b->data.d6);
#endif

  abort ();
}

/* Find the position of an IP in an address list. This is useful when the
   IP needs to be later matched with an entry in the address list it came
   from. */
int
address_list_pos_for_ip (const struct address_list *al, const ip_address *ip)
{
  for (int i = 0; i < al->count; i++)
    if (ip_address_equal (&al->entries[i].ip, ip))
      return i;

  return -1;
}

/* Check if an address list contains a certain IP. */
bool
address_list_contains (const struct address_list *al, const ip_address *ip)
{
  return address_list_pos_for_ip (al, ip) >= 0;
}

static struct address_list *
address_list_new (int count)
{
  struct address_list *al;

  assert (count > 0);

  al = xnew0 (struct address_list);
  al->entries = xnew0_array (struct address_entry, count);
  al->count = count;
  al->refcount = 1;
  return al;
}

/* Mark the INDEXth element of AL as faulty, so that the next time
   this address list is used, the faulty element will be skipped.  */

void
address_list_set_faulty (struct address_list *al, int index)
{
  /* We assume that the address list is traversed in order, so that a
     "faulty" attempt is always preceded with all-faulty addresses,
     and this is how Wget uses it.  */
  assert (index == al->faulty);
  if (index != al->faulty)
    {
      logprintf (LOG_ALWAYS, "index: %d\nal->faulty: %d\n", index, al->faulty);
      logprintf (LOG_ALWAYS, _("Error in handling the address list.\n"));
      logprintf (LOG_ALWAYS, _("Please report this issue to bug-wget@gnu.org\n"));
      abort();
    }

  ++al->faulty;
  if (al->faulty >= al->count)
    /* All addresses have been proven faulty.  Since there's not much
       sense in returning the user an empty address list the next
       time, we'll rather make them all clean, so that they can be
       retried anew.  */
    al->faulty = 0;
}

/* Set the "connected" flag to true.  This flag used by connect.c to
   see if the host perhaps needs to be resolved again.  */

void
address_list_set_connected (struct address_list *al)
{
  al->connected = true;
}

/* Return the value of the "connected" flag. */

bool
address_list_connected_p (const struct address_list *al)
{
  return al->connected;
}

#ifdef ENABLE_IPV6

/* Create an address_list from the addresses in the given struct
   addrinfo.  */

static struct address_list *
address_list_from_addrinfo (const struct addrinfo *ai)
{
  struct address_list *al;
  const struct addrinfo *ptr;
  int cnt;
  struct address_entry *entry;

  cnt = 0;
  for (ptr = ai; ptr != NULL ; ptr = ptr->ai_next)
    if (ptr->ai_family == AF_INET || ptr->ai_family == AF_INET6)
      ++cnt;
  if (cnt == 0)
    return NULL;

  al = address_list_new (cnt);

  entry = al->entries;
  for (ptr = ai; ptr != NULL; ptr = ptr->ai_next)
    if (ptr->ai_family == AF_INET6)
      {
        const struct sockaddr_in6 *sin6 =
          (const struct sockaddr_in6 *)ptr->ai_addr;
        entry->ip.family = AF_INET6;
        entry->ip.data.d6 = sin6->sin6_addr;
#ifdef HAVE_SOCKADDR_IN6_SCOPE_ID
        entry->ip.ipv6_scope = sin6->sin6_scope_id;
#endif
        ++entry;
      }
    else if (ptr->ai_family == AF_INET)
      {
        const struct sockaddr_in *sin =
          (const struct sockaddr_in *)ptr->ai_addr;
        entry->ip.family = AF_INET;
        entry->ip.data.d4 = sin->sin_addr;
        ++entry;
      }
  assert (entry - al->entries == cnt);
  return al;
}

/* Compare two IP addresses by family, giving preference to the IPv4
   address (sorting it first).  In other words, return -1 if ADDR1 is
   IPv4 and ADDR2 is IPv6, +1 if ADDR1 is IPv6 and ADDR2 is IPv4, and
   0 otherwise.

   This is intended to be used as the comparator arg to a qsort-like
   sorting function, which is why it accepts generic pointers.  */

static int
cmp_prefer_ipv4 (const void *addr1, const void *addr2)
{
  const struct address_entry *entry1 = addr1;
  const struct address_entry *entry2 = addr2;

  return (entry1->ip.family != AF_INET) - (entry2->ip.family != AF_INET);
}

/* Like the above, but give preference to the IPv6 address.  */

static int
cmp_prefer_ipv6 (const void *addr1, const void *addr2)
{
  const struct address_entry *entry1 = addr1;
  const struct address_entry *entry2 = addr2;

  return (entry1->ip.family != AF_INET6) - (entry2->ip.family != AF_INET6);
}

#else  /* not ENABLE_IPV6 */

/* Create an address_list from a NULL-terminated vector of IPv4
   addresses.  This kind of vector is returned by gethostbyname.  */

static struct address_list *
address_list_from_ipv4_addresses (char **vec)
{
  int count, i;
  struct address_list *al;

  count = 0;
  while (vec[count])
    ++count;
  assert (count > 0);

  al = address_list_new (count);

  for (i = 0; i < count; i++)
    {
      ip_address *ip = &al->entries[i].ip;
      ip->family = AF_INET;
      memcpy (IP_INADDR_DATA (ip), vec[i], 4);
    }

  return al;
}

#endif /* not ENABLE_IPV6 */

static void
address_list_delete (struct address_list *al)
{
  xfree (al->entries);
  xfree (al);
}

/* Mark the address list as being no longer in use.  This will reduce
   its reference count which will cause the list to be freed when the
   count reaches 0.  */

void
address_list_release (struct address_list *al)
{
  --al->refcount;
  DEBUGP (("Releasing 0x%0*lx (new refcount %d).\n", PTR_FORMAT (al),
           al->refcount));
  if (al->refcount <= 0)
    {
      DEBUGP (("Deleting unused 0x%0*lx.\n", PTR_FORMAT (al)));
      address_list_delete (al);
    }
}

/* Rotates the addresses on the list.  */
void
address_list_rotate (struct address_list *al)
{
  int count, i;
  struct address_entry tmp;
  struct address_entry *entries;

  count = al->count;
  entries = al->entries;

  if (count >= 2)
  {
    memcpy (&tmp, &entries[0], sizeof (struct address_entry));
    for (i = 0; i < count - 1; i++)
      memcpy (&entries[i], &entries[i+1], sizeof (struct address_entry));
    memcpy (&entries[count - 1], &tmp, sizeof (struct address_entry));
  }
}

/* Return true if one of the IP subnets contains the IP, else false. */

bool
subnets_list_contains (const subnets_list *list, const ip_address *ip)
{
  int i, j;
  int mask_remain, mask_shift;
  bool no_match;
  uint32_t ip4_int;

  if (list == NULL)
    return false;
  /* Convert to host bytes order. */
  if (ip->family == AF_INET)
    ip4_int = ntohl(ip->data.d4.s_addr);

  /* Compare the masked IPs of matching families. */
  for (i = 0; i < list->count; i++)
    {
      subnet *sub = list->subnets + i;

      if (ip->family != sub->ip.family)
        continue;

      /* Shift the IP and compare with the subnet. */
      if (ip->family == AF_INET
          && ip4_int >> sub->mask_shift4 == sub->masked4)
        return true;
#ifdef ENABLE_IPV6
      else if (ip->family == AF_INET6
#ifdef HAVE_SOCKADDR_IN6_SCOPE_ID
               && ip->ipv6_scope == sub->ip.ipv6_scope
#endif
              )
        {
          no_match = false;
          /* For each of the 16 bytes of the parsed IPv6 address, check if the
             byte should be entirely, partially or not equal. In the case the
             byte should be partially equal, both are shifted and then compared.
          */
          for (j = 0; j < 16; j++)
            {
              mask_remain = sub->mask - j * 8;
              if (mask_remain <= 0)
                return true;
              if (mask_remain >= 8)
                mask_remain = 8;
              mask_shift = 8 - mask_remain;
              if (sub->ip.data.d6.s6_addr[j] << mask_shift != ip->data.d6.s6_addr[j] << mask_shift)
                {
                  no_match = true;
                  break;
                }
            }
          if (no_match)
            continue;

          return true;
        }
#endif
     }

  return false;
}

/* Parse a string consisting of IP and subnet mask and store result in given
   subnet struct. If no subnet mask is give, the maximum subnet mask is taken
   which effectively create a subnet of a single IP. */

bool
subnet_from_string (subnet *sub, const char *ip_str)
{
  char *token;
  bool no_error = false;
  int mask_bits;
  int max_bits;
  int mask_shift4;
  uint32_t ip4_int;
  struct in_addr a4;
#ifdef ENABLE_IPV6
  struct in6_addr a6;
#endif

  char *temp_ip_str = strdup (ip_str);

  token = strtok (temp_ip_str, "/");

  /* Parse subnet string for IPv4 of IPv6. */
  if (inet_pton (AF_INET, token, &a4) == 1)
    {
      max_bits = 32;
      ip4_int = ntohl(a4.s_addr);
      sub->ip.data.d4 = a4;
      sub->ip.family = AF_INET;
    }
#ifdef ENABLE_IPV6
  else if (inet_pton (AF_INET6, token, &a6) == 1)
    {
      max_bits = 128;
      sub->ip.data.d6 = a6;
      sub->ip.family = AF_INET6;
    }
#endif
  else
    goto end;

  token = strtok (NULL, "/");
  mask_bits = 0;
  if (token != NULL)
    mask_bits = atoi (token);
  if (mask_bits == 0)
    mask_bits = max_bits;

  if (mask_bits < 0 || mask_bits > max_bits)
    goto end;

  sub->mask = mask_bits;
  /* In the case of IPv4, already shift the subnet IP. */
  if (sub->ip.family == AF_INET)
    {
      mask_shift4 = max_bits - mask_bits;
      sub->mask_shift4 = mask_shift4;
      sub->masked4 = ip4_int >> mask_shift4;
    }

  no_error = true;

 end:
  xfree (temp_ip_str);
  return no_error;
}

/* Create a subnet list of certain size. */

subnets_list *
init_subnets_list (int count)
{
  subnets_list *list;

  list = xnew0 (subnets_list);
  list->count = count;
  list->subnets = xnew0_array (subnet, count);

  return list;
}

/* Init the reserved IPs in reserved_subnets into reserved_subnets_list. */

void
init_reserved_ips ()
{
  int i;
  int count = 0;
  int skipped = 0;

  if (reserved_subnets_list != NULL)
    abort ();

  /* The terminated reserved subnets are skipped. */
  for (i = 0; i < countof (reserved_subnets); i++)
    if (!reserved_subnets[i].terminated)
      count++;

  reserved_subnets_list = init_subnets_list (count);

  for (i = 0; i < countof (reserved_subnets); i++)
    {
      if (reserved_subnets[i].terminated)
        {
          skipped++;
          continue;
        }

      DEBUGP (("Adding reject rule for reserved subnet %s.\n",
               reserved_subnets[i].subnet));
      if (!subnet_from_string (reserved_subnets_list->subnets + i - skipped,
                               reserved_subnets[i].subnet))
        abort ();
    }
}

/* Check if an IP is accepted according to the user set accepted list. */

bool
is_accepted_ip_address (const ip_address *ip)
{
  return subnets_list_contains (accepted_subnets_list, ip);
}

/* Check if an IP is rejected according to possibly set reserved subnets, or the
   user set rejected list. */

bool
is_rejected_ip_address (const ip_address *ip)
{
  return subnets_list_contains (rejected_subnets_list, ip)
    || subnets_list_contains (reserved_subnets_list, ip);
}

/* Add the list of subnets strings to the internal accepted, preferred,
   deferred, or rejected subnets list according to the given type. This can
   only be done once for each type. The supported types are ACCEPT, PREFER,
   DEFER, and REJECT. */

bool
init_user_subnets_list (enum subnet_list_type type, char **subnets)
{
  int i;
  int count = 0;
  const char *type_name;
  subnets_list **target_list;

  switch (type)
    {
    case SUBNET_LIST_REJECT:
      type_name = "REJECT";
      target_list = &rejected_subnets_list;
      break;
    case SUBNET_LIST_DEFER:
      type_name = "DEFER";
      target_list = &deferred_subnets_list;
      break;
    case SUBNET_LIST_PREFER:
      type_name = "PREFER";
      target_list = &preferred_subnets_list;
      break;
    case SUBNET_LIST_ACCEPT:
      type_name = "ACCEPT";
      target_list = &accepted_subnets_list;
      break;
    default:
      abort ();
    }

  for (i = 0; subnets[i]; i++)
    count++;

  if (count == 0)
    return true;

  subnets_list *list = init_subnets_list (count);

  for (i = 0; subnets[i]; i++)
    {
      DEBUGP (("Adding type %s rule for subnet %s.\n", type_name, subnets[i]));
      if (!subnet_from_string (list->subnets + i, subnets[i]))
        return false;
    }

  if (*target_list != NULL)
    abort ();
  *target_list = list;

  return true;
}

/* Compare preference and "deference" for two IPs using their respective
   subnet lists, to be used for stable_sort. */
static int
cmp_prefer_subnets (const void *addr1, const void *addr2)
{
  const struct address_entry *entry1 = addr1;
  const struct address_entry *entry2 = addr2;
  int preference1 = 0;
  int preference2 = 0;

  if (subnets_list_contains (preferred_subnets_list, &entry1->ip))
    preference1 = 1;
  else if (subnets_list_contains (deferred_subnets_list, &entry1->ip))
    preference1 = -1;

  if (subnets_list_contains (preferred_subnets_list, &entry2->ip))
    preference2 = 1;
  else if (subnets_list_contains (deferred_subnets_list, &entry2->ip))
    preference2 = -1;

  return preference2 - preference1;
}

/* Versions of gethostbyname and getaddrinfo that support timeout. */

#ifndef ENABLE_IPV6

struct ghbnwt_context {
  const char *host_name;
  struct hostent *hptr;
};

static void
gethostbyname_with_timeout_callback (void *arg)
{
  struct ghbnwt_context *ctx = (struct ghbnwt_context *)arg;
  ctx->hptr = gethostbyname (ctx->host_name);
}

/* Just like gethostbyname, except it times out after TIMEOUT seconds.
   In case of timeout, NULL is returned and errno is set to ETIMEDOUT.
   The function makes sure that when NULL is returned for reasons
   other than timeout, errno is reset.  */

static struct hostent *
gethostbyname_with_timeout (const char *host_name, double timeout)
{
  struct ghbnwt_context ctx;
  ctx.host_name = host_name;
  if (run_with_timeout (timeout, gethostbyname_with_timeout_callback, &ctx))
    {
      SET_H_ERRNO (HOST_NOT_FOUND);
      errno = ETIMEDOUT;
      return NULL;
    }
  if (!ctx.hptr)
    errno = 0;
  return ctx.hptr;
}

/* Print error messages for host errors.  */
static const char *
host_errstr (int error)
{
  /* Can't use switch since some of these constants can be equal,
     which makes the compiler complain about duplicate case
     values.  */
  if (error == HOST_NOT_FOUND
      || error == NO_RECOVERY
      || error == NO_DATA
      || error == NO_ADDRESS)
    return _("Unknown host");
  else if (error == TRY_AGAIN)
    /* Message modeled after what gai_strerror returns in similar
       circumstances.  */
    return _("Temporary failure in name resolution");
  else
    return _("Unknown error");
}

#else  /* ENABLE_IPV6 */

struct gaiwt_context {
  const char *node;
  const char *service;
  const struct addrinfo *hints;
  struct addrinfo **res;
  int exit_code;
};

static void
getaddrinfo_with_timeout_callback (void *arg)
{
  struct gaiwt_context *ctx = (struct gaiwt_context *)arg;
  ctx->exit_code = getaddrinfo (ctx->node, ctx->service, ctx->hints, ctx->res);
}

/* Just like getaddrinfo, except it times out after TIMEOUT seconds.
   In case of timeout, the EAI_SYSTEM error code is returned and errno
   is set to ETIMEDOUT.  */

static int
getaddrinfo_with_timeout (const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res,
                          double timeout)
{
  struct gaiwt_context ctx;
  ctx.node = node;
  ctx.service = service;
  ctx.hints = hints;
  ctx.res = res;

  if (run_with_timeout (timeout, getaddrinfo_with_timeout_callback, &ctx))
    {
      errno = ETIMEDOUT;
      return EAI_SYSTEM;
    }
  return ctx.exit_code;
}

#endif /* ENABLE_IPV6 */

/* Return a textual representation of ADDR, i.e. the dotted quad for
   IPv4 addresses, and the colon-separated list of hex words (with all
   zeros omitted, etc.) for IPv6 addresses.  */

const char *
print_address (const ip_address *addr)
{
  static char buf[64];

  if (!inet_ntop (addr->family, IP_INADDR_DATA (addr), buf, sizeof buf))
    snprintf (buf, sizeof buf, "<error: %s>", strerror (errno));

  return buf;
}

/* The following two functions were adapted from glibc's
   implementation of inet_pton, written by Paul Vixie. */

static bool
is_valid_ipv4_address (const char *str, const char *end)
{
  bool saw_digit = false;
  int octets = 0;
  int val = 0;

  while (str < end)
    {
      int ch = *str++;

      if (ch >= '0' && ch <= '9')
        {
          val = val * 10 + (ch - '0');

          if (val > 255)
            return false;
          if (!saw_digit)
            {
              if (++octets > 4)
                return false;
              saw_digit = true;
            }
        }
      else if (ch == '.' && saw_digit)
        {
          if (octets == 4)
            return false;
          val = 0;
          saw_digit = false;
        }
      else
        return false;
    }
  if (octets < 4)
    return false;

  return true;
}

bool
is_valid_ipv6_address (const char *str, const char *end)
{
  /* Use lower-case for these to avoid clash with system headers.  */
  enum {
    ns_inaddrsz  = 4,
    ns_in6addrsz = 16,
    ns_int16sz   = 2
  };

  const char *curtok;
  int tp;
  const char *colonp;
  bool saw_xdigit;
  unsigned int val;

  tp = 0;
  colonp = NULL;

  if (str == end)
    return false;

  /* Leading :: requires some special handling. */
  if (*str == ':')
    {
      ++str;
      if (str == end || *str != ':')
        return false;
    }

  curtok = str;
  saw_xdigit = false;
  val = 0;

  while (str < end)
    {
      int ch = *str++;

      /* if ch is a number, add it to val. */
      if (c_isxdigit (ch))
        {
          val <<= 4;
          val |= _unhex (ch);
          if (val > 0xffff)
            return false;
          saw_xdigit = true;
          continue;
        }

      /* if ch is a colon ... */
      if (ch == ':')
        {
          curtok = str;
          if (!saw_xdigit)
            {
              if (colonp != NULL)
                return false;
              colonp = str + tp;
              continue;
            }
          else if (str == end)
            return false;
          if (tp > ns_in6addrsz - ns_int16sz)
            return false;
          tp += ns_int16sz;
          saw_xdigit = false;
          val = 0;
          continue;
        }

      /* if ch is a dot ... */
      if (ch == '.' && (tp <= ns_in6addrsz - ns_inaddrsz)
          && is_valid_ipv4_address (curtok, end) == 1)
        {
          tp += ns_inaddrsz;
          saw_xdigit = false;
          break;
        }

      return false;
    }

  if (saw_xdigit)
    {
      if (tp > ns_in6addrsz - ns_int16sz)
        return false;
      tp += ns_int16sz;
    }

  if (colonp != NULL)
    {
      if (tp == ns_in6addrsz)
        return false;
      tp = ns_in6addrsz;
    }

  if (tp != ns_in6addrsz)
    return false;

  return true;
}

/* Simple host cache, used by lookup_host to speed up resolving.  The
   cache doesn't handle TTL because Wget is a fairly short-lived
   application.  Refreshing is attempted when connect fails, though --
   see connect_to_host.  */

/* Hold a separate cache for bootstrap dns channel, in case there is overlap
   between them. */
enum host_cache
{
  DOWNLOAD_CACHE,
  BOOTSTRAP_CACHE,
  EXPLICIT_BOOTSTRAP_CACHE
};
static struct hash_table *address_caches[EXPLICIT_BOOTSTRAP_CACHE + 1];


/* Return the host's resolved addresses from the cache, if
   available.  */

static struct address_list *
cache_query (enum host_cache cache, const char *host)
{
  struct address_list *al;
  if (!address_caches[cache])
    return NULL;
  al = hash_table_get (address_caches[cache], host);
  if (al)
    {
      DEBUGP (("Found %s in address cache (%p)\n", host, (void *) al));
      ++al->refcount;
      return al;
    }
  return NULL;
}

/* Cache the DNS lookup of HOST.  Subsequent invocations of
   lookup_host will return the cached value.  */

static void
cache_store (enum host_cache cache, const char *host, struct address_list *al)
{
  if (!address_caches[cache])
    address_caches[cache] = make_nocase_string_hash_table (0);

  ++al->refcount;
  hash_table_put (address_caches[cache], xstrdup_lower (host), al);

  IF_DEBUG
    {
      int i;
      debug_logprintf ("Caching %s =>", host);
      for (i = 0; i < al->count; i++)
        debug_logprintf (" %s", print_address (&al->entries[i].ip));
      debug_logprintf ("\n");
    }
}

/* Remove HOST from the DNS cache.  Does nothing is HOST is not in
   the cache.  */

static void
cache_remove (enum host_cache cache, const char *host)
{
  struct address_list *al;
  if (!address_caches[cache])
    return;
  al = hash_table_get (address_caches[cache], host);
  if (al)
    {
      address_list_release (al);
      hash_table_remove (address_caches[cache], host);
    }
}

#ifdef HAVE_LIBCARES
static ares_channel ares;
static ares_channel ordered_ares;
static ares_channel bootstrap_ares;
static ares_channel hosts_ares;
static ip_address bind_dns_ip;

struct dns_server
{
  char *address;
  enum dns_transport transport;
  bool use_tls;
  int socket_type;
  int cached_socket;
  struct address_entry cached_peer;
};

static struct dns_server_list
{
  struct dns_server *entries;
  size_t count;
  bool ordered;
  bool secure;
} dns_lists[EXPLICIT_BOOTSTRAP_CACHE + 1];

static bool secure_only;
static ares_bool_t default_dns_tcp;

/* Split and read the servers list and maybe copy raw DNS server for c-ares. */
static void
parse_dns_servers (enum host_cache cache, const char *list, char **regular_servers)
{
  struct dns_server_list *servers = &dns_lists[cache];
  char *out = NULL;

  for (const char *p = list; p && *p; )
    {
      const char *end = p + strcspn (p, ",");
      char *address = strdup_trimmed_space (p, end);

      p = *end ? end + 1 : end;

      if (!*address)
        {
          xfree (address);
          continue;
        }

      bool https = c_strncasecmp (address, "https://", 8) == 0;
      enum dns_transport transport = DNS_RAW;
      int socket_type = 0;
      if (https || c_strncasecmp (address, "http://", 7) == 0)
        transport = DNS_DOH;
      else if (c_strncasecmp (address, "tls://", 6) == 0)
        transport = DNS_DOT;

      if (transport != DNS_RAW)
        {
          if (cache == BOOTSTRAP_CACHE)
            {
              xfree (address);
              continue;
            }
          servers->secure = true;
        }
      else
        {
          if (c_strncasecmp (address, "udp://", 6) == 0)
            socket_type = SOCK_DGRAM;
          else if (c_strncasecmp (address, "tcp://", 6) == 0)
            socket_type = SOCK_STREAM;
          if (socket_type)
            {
              servers->ordered = true;
              /* Make these dns:// URIs so c-ares iterprets them as regular
                 DNS servers, the socket_type is used then to either use UDP
                 or TCP. */
              memcpy (address, "dns", 3);
            }

          /* Copy regular DNS servers for c-ares if wanted. */
          if (regular_servers)
            {
              size_t len = strlen (address);
              if (!out)
                out = *regular_servers = xmalloc (strlen (list) + 1);
              else
                *out++ = ',';
              memcpy (out, address, len + 1);
              out += len;
            }
        }

      servers->entries = xreallocarray (servers->entries, servers->count + 1,
                                        sizeof (*servers->entries));
      servers->entries[servers->count++] = (struct dns_server) {
        .address = address,
        .transport = transport,
        .use_tls = https || transport == DNS_DOT,
        .socket_type = socket_type,
        .cached_socket = -1
      };
    }

  if (servers->count && !opt.dns_tcp_fallback)
    servers->ordered = true;
}

/* Check and read --dns-server and --dns-bootstrap-servers. */
static bool
init_dns_servers (struct ares_options *options, int optmask)
{
  struct dns_server_list *download = &dns_lists[DOWNLOAD_CACHE];
  bool select_answers = opt.dns_resolver_policy != DNS_ANSWER_DEFAULT;
  char *regular = NULL;
  char *system = NULL;
  int status;

  if (opt.dns_servers)
    parse_dns_servers (DOWNLOAD_CACHE, opt.dns_servers, &regular);
  bool select_bootstrap = download->secure
                          && opt.dns_bootstrap_policy != DNS_ANSWER_DEFAULT;
  if (!regular && (!opt.dns_tcp_fallback || select_bootstrap
                   || (!download->count && select_answers)))
    {
      system = ares_get_servers_csv (ares);
      if (!system)
        return false;
      if (!download->count)
        parse_dns_servers (DOWNLOAD_CACHE, system, NULL);
    }
  if (download->ordered || !opt.dns_tcp_fallback || select_bootstrap)
    parse_dns_servers (BOOTSTRAP_CACHE, regular ? opt.dns_servers : system, NULL);
  ares_free_string (system);

  secure_only = download->secure && !regular;
  if (download->secure || select_answers)
    download->ordered = true;

  if (regular)
    {
      status = ares_set_servers_csv (ares, regular);
      xfree (regular);
      if (status != ARES_SUCCESS)
        {
          fprintf (stderr, _("Failed to set DNS server(s) '%s' (%d)\n"),
                   opt.dns_servers, status);
          return false;
        }
    }

  if (opt.dns_bootstrap_servers && download->secure)
    {
      parse_dns_servers (EXPLICIT_BOOTSTRAP_CACHE, opt.dns_bootstrap_servers, &regular);

      status = ares_dup (&bootstrap_ares, ares);
      if (status == ARES_SUCCESS)
        {
          if (dns_lists[EXPLICIT_BOOTSTRAP_CACHE].secure)
            status = ARES_EBADSTR;
          else
            status = ares_set_servers_csv (bootstrap_ares,
                                           regular ? regular : opt.dns_bootstrap_servers);
        }
      xfree (regular);
      if (status != ARES_SUCCESS)
        {
          fprintf (stderr, _("Failed to set DoH/DoT bootstrap DNS server(s) '%s' (%d)\n"),
                   opt.dns_bootstrap_servers, status);
          return false;
        }
    }

  bool ordered_bootstrap = select_bootstrap || dns_lists[BOOTSTRAP_CACHE].ordered
                           || dns_lists[EXPLICIT_BOOTSTRAP_CACHE].ordered;
  if ((download->ordered && !secure_only) || ordered_bootstrap)
    {
      /* Go through ordered entries outside of c-ares. */
      options->tries = 1;
      if (select_answers || ordered_bootstrap)
        optmask |= ARES_OPT_QUERY_CACHE;

      status = ares_init_options (&ordered_ares, options, optmask | ARES_OPT_TRIES);
      if (status != ARES_SUCCESS)
        return false;

      default_dns_tcp = ares_set_query_tcp (ordered_ares, ARES_FALSE);
    }
  return true;
}

bool
init_dns (void)
{
  bool select_dns_answers = opt.dns_resolver_policy != DNS_ANSWER_DEFAULT;
  bool custom_dns_query = opt.dns_request_flags || opt.dns_edns_options;
  bool have_hosts_lookup = false;
  bool capture_dns_warc = opt.warc_filename != NULL
    && (opt.warc_dns_request_response || opt.warc_dns_resource);

  if (strcmp (opt.doh_method, "GET") != 0
      && strcmp (opt.doh_method, "POST") != 0)
    {
      fprintf (stderr, _("Unsupported --doh-method '%s'\n"), opt.doh_method);
      return false;
    }

  if (!(opt.bind_dns_address || opt.dns_servers || opt.host_lookups
        || opt.hosts_file || opt.resolvconf_file || select_dns_answers
        || !opt.dns_search || opt.dns_tcp || !opt.dns_tcp_fallback || custom_dns_query
        || !opt.dns_edns || !opt.dns_edns_fallback))
    return true;

  struct ares_options options;
  int optmask = ARES_OPT_LOOKUPS | ARES_OPT_FLAGS;

  if (ares_library_init (ARES_LIB_INIT_ALL))
    {
      fprintf (stderr, _("Failed to init libcares\n"));
      return false;
    }

  /* Resolve from hosts, and then DNS unless an explicit order was given. */
  if (!opt.host_lookups)
    opt.host_lookups = sepstring ("hosts,dns");

  for (int i = 0; opt.host_lookups[i]; i++)
    {
      if (i == 9)
        {
          fprintf (stderr, _("Up to 9 options supported in --host-lookups\n"));
          return false;
        }
      if (strcasecmp (opt.host_lookups[i], "hosts") == 0)
        have_hosts_lookup = true;
      else if (strcasecmp (opt.host_lookups[i], "dns") != 0)
        {
          fprintf (stderr, _("Unsupported --host-lookups option\n"));
          return false;
        }
    }

  /* Function lookup_hosts handled DNS server order, the following is
     only for c-ares initialization. */
  xzero (options);
  options.lookups = "b";
  options.flags = opt.dns_edns ? ARES_FLAG_EDNS : 0;
  if (!opt.dns_edns_fallback)
    options.flags |= ARES_FLAG_NOEDNSFALLBACK;
  if (custom_dns_query && !dns_init_request_options (&options.flags))
    return false;
  if (!opt.dns_search)
    options.flags |= ARES_FLAG_NOSEARCH;
  if (opt.dns_tcp)
    options.flags |= ARES_FLAG_USEVC;
  /* Do not let c-ares keep a cache when writing a WARC so record IDs
     can be clearly associated. */
  if (!opt.dns_cache || capture_dns_warc)
    {
      optmask |= ARES_OPT_QUERY_CACHE;
      options.qcache_max_ttl = 0;
    }
  if (opt.resolvconf_file)
    {
      optmask |= ARES_OPT_RESOLVCONF;
      options.resolvconf_path = opt.resolvconf_file;
    }
  int status = ares_init_options (&ares, &options, optmask);
  if (status == ARES_SUCCESS && custom_dns_query)
    dns_set_query_callbacks (ares);
  if (status != ARES_SUCCESS || !init_dns_servers (&options, optmask))
    {
      fprintf (stderr, _("Failed to init c-ares channel with options\n"));
      return false;
    }

  if (custom_dns_query && ordered_ares)
    dns_set_query_callbacks (ordered_ares);

  if (have_hosts_lookup)
    {
      struct ares_options options;
      int optmask = ARES_OPT_LOOKUPS;

      xzero (options);
      options.lookups = "f";
      if (!opt.dns_cache)
        {
          optmask |= ARES_OPT_QUERY_CACHE;
          options.qcache_max_ttl = 0;
        }
      if (opt.hosts_file)
        {
          optmask |= ARES_OPT_HOSTS_FILE;
          options.hosts_path = opt.hosts_file;
        }
      if (ares_init_options (&hosts_ares, &options, optmask) != ARES_SUCCESS)
        {
          fprintf (stderr, _("Failed to init c-ares hosts channel\n"));
          return false;
        }
    }

  if (opt.bind_dns_address)
    {
      if (inet_pton (AF_INET, opt.bind_dns_address, &bind_dns_ip.data.d4) == 1)
        {
          unsigned int a4 = ntohl (bind_dns_ip.data.d4.s_addr);
          bind_dns_ip.family = AF_INET;
          ares_set_local_ip4 (ares, a4);
          if (ordered_ares)
            ares_set_local_ip4 (ordered_ares, a4);
          if (bootstrap_ares != NULL)
            ares_set_local_ip4 (bootstrap_ares, a4);
        }
#ifdef ENABLE_IPV6
      else if (inet_pton (AF_INET6, opt.bind_dns_address, &bind_dns_ip.data.d6) == 1)
        {
          const unsigned char *a6 = bind_dns_ip.data.d6.s6_addr;
          bind_dns_ip.family = AF_INET6;
          ares_set_local_ip6 (ares, a6);
          if (ordered_ares)
            ares_set_local_ip6 (ordered_ares, a6);
          if (bootstrap_ares != NULL)
            ares_set_local_ip6 (bootstrap_ares, a6);
        }
#endif
      else
        {
          fprintf (stderr, _("Failed to parse IP address '%s'\n"), opt.bind_dns_address);
          return false;
        }
    }

  return true;
}

/* Prevent doing the TCP fallback if we explicitly noted UDP should be used. */
static int
ares_dns_udp_only_callback (ares_socket_t fd _GL_UNUSED, int type, void *arg _GL_UNUSED)
{
  if (type == SOCK_STREAM)
    return -1;
  return ARES_SUCCESS;
}

static struct address_list *
merge_address_lists (struct address_list *al1, struct address_list *al2)
{
  int count = al1->count + al2->count;

  /* merge al2 into al1 */
  al1->entries = xrealloc (al1->entries, sizeof (*al1->entries) * count);
  memcpy (al1->entries + al1->count, al2->entries, sizeof (*al2->entries) * al2->count);
  al1->count = count;

  address_list_delete (al2);

  return al1;
}

static struct address_list *
address_list_from_hostent (struct hostent *host)
{
  int count, i;
  struct address_list *al;

  for (count = 0; host->h_addr_list[count]; count++)
    ;

  assert (count > 0);

  al = address_list_new (count);

  for (i = 0; i < count; i++)
    {
      ip_address *ip = &al->entries[i].ip;

      ip->family = host->h_addrtype;
      memcpy (IP_INADDR_DATA (ip), host->h_addr_list[i], ip->family == AF_INET ? 4 : 16);
    }

  return al;
}

/* Since GnuLib's select() (i.e. rpl_select()) cannot handle socket-numbers
 * returned from C-ares, we must use the original select() from Winsock.
 */
#ifdef WINDOWS
#undef select
#endif

static void
wait_ares (ares_channel channel)
{
  struct ptimer *timer = NULL;

  if (opt.dns_timeout)
    timer = ptimer_new ();

  for (;;)
    {
      struct timeval *tvp, tv;
      fd_set read_fds, write_fds;
      int nfds, rc;

      FD_ZERO (&read_fds);
      FD_ZERO (&write_fds);
      nfds = ares_fds (channel, &read_fds, &write_fds);
      if (nfds == 0)
        break;

      if (timer)
        {
          double max = opt.dns_timeout - ptimer_measure (timer);

          tv.tv_sec = (long) max;
          tv.tv_usec = 1000000 * (max - (long) max);
          tvp = ares_timeout (channel, &tv, &tv);
        }
      else
        tvp = ares_timeout (channel, NULL, &tv);

      rc = select (nfds, &read_fds, &write_fds, NULL, tvp);
      if (rc == 0 && timer && ptimer_measure (timer) >= opt.dns_timeout)
        ares_cancel (channel);
      else
        ares_process (channel, &read_fds, &write_fds);
    }
  if (timer)
    ptimer_destroy (timer);
}

static void
dns_timing_start (struct dns_timing *timing)
{
  timing->sent = time (NULL);
  timing->timer = ptimer_new ();
}

static void
dns_timing_finish (struct dns_timing *timing)
{
  ptimer_measure (timing->timer);
  timing->received = time (NULL);
}

enum dns_lookup_status {
  DNS_ANSWERED,
  DNS_RETRY,
  DNS_CAPTURE_FAILED
};

struct ares_host_result
{
  struct address_list *al;
  bool retry;
};

static void
ares_hostbyname_callback (void *arg, int status, int timeouts _GL_UNUSED,
                          struct hostent *host)
{
  struct ares_host_result *result = arg;

  if (host && status == ARES_SUCCESS)
    result->al = address_list_from_hostent (host);
  else if (status == ARES_ENOTFOUND || status == ARES_ENODATA)
    result->retry = false;
  else
    result->retry = true;
}

/* Collect addresses from the DNS reply that match the request. */
static bool
dns_parse_reply (const unsigned char *request, size_t request_length,
                 const unsigned char *response, size_t response_length,
                 struct dns_message *reply)
{
  if (!dns_parse_matching_reply (request, request_length, response, response_length, reply))
    return false;

  ares_dns_rec_type_t qtype = reply->family == AF_INET ? ARES_REC_TYPE_A
                                                       : ARES_REC_TYPE_AAAA;

  int count = 0;
  for (int i = 0; i < reply->answer_count; i++)
    {
      const ares_dns_rr_t *rr = ares_dns_record_rr_get_const (reply->record,
                                                              ARES_SECTION_ANSWER, i);
      if (ares_dns_rr_get_class (rr) != ARES_CLASS_IN
          || ares_dns_rr_get_type (rr) != qtype)
        continue;

      if (!reply->al)
        reply->al = address_list_new (reply->answer_count - i);

      ip_address *ip = &reply->al->entries[count++].ip;
      ip->family = reply->family;
      if (ip->family == AF_INET)
        ip->data.d4 = *ares_dns_rr_get_addr (rr, ARES_RR_A_ADDR);
#ifdef ENABLE_IPV6
      else
        memcpy (&ip->data.d6, ares_dns_rr_get_addr6 (rr, ARES_RR_AAAA_ADDR),
                sizeof (ip->data.d6));
#endif
    }

  /* Trim entries array. */
  if (reply->al && count < reply->al->count)
    {
      reply->al->entries = xreallocarray (reply->al->entries, count,
                                          sizeof (*reply->al->entries));
      reply->al->count = count;
    }

  return true;
}

static struct address_list *ares_lookup_dns (ares_channel, const char *, int,
                                             enum dns_lookup_status *);
static struct address_list *lookup_host_with_status (const char *, int, bool, bool *);

/* Store the addresses from an accepted answer. Return whether to stop looking
   up more addresses. */
static bool
accept_dns_answer (enum dns_policy policy, struct address_list **result,
                   struct address_list *answer)
{
  if (answer)
    {
      int start = *result ? (*result)->count : 0;
      if (*result)
        answer = merge_address_lists (*result, answer);

      if (policy == DNS_ANSWER_COLLECT_ALL)
        {
          /* Keep the first entry for each IP, including its DNS WARC record ID. */
          int count = answer->count;
          answer->count = start;
          for (int i = start; i < count; i++)
            if (!address_list_contains (answer, &answer->entries[i].ip))
              answer->entries[answer->count++] = answer->entries[i];
        }
      *result = answer;
    }
  if (policy == DNS_ANSWER_FIRST_POSITIVE)
    return answer != NULL;
  return policy == DNS_ANSWER_DEFAULT;
}

/* Try the configured servers in order for one family. */
static struct address_list *
ordered_dns_lookup (const char *host, int family, enum host_cache cache,
                    enum dns_policy policy, enum dns_lookup_status *status)
{
  struct dns_server_list *servers = &dns_lists[cache];
  struct address_list *al = NULL;

  *status = DNS_RETRY;

  for (size_t n = 0; n < servers->count; n++)
    {
      struct dns_server *server = &servers->entries[n];
      enum dns_transport transport = server->transport;
      bool use_tls = server->use_tls;
      struct address_list *answer = NULL;
      enum dns_lookup_status server_status = DNS_RETRY;
      unsigned char *edns_query = NULL;
      size_t edns_length = 0;
      struct address_list *resolver_al = NULL;
      char *resolver_host = NULL;
      struct url *u = NULL;
      int resolver_port;

      /* Use c-ares for lookup (with callbacks). */
      if (transport == DNS_RAW)
        {
          ares_bool_t tcp = default_dns_tcp;
          if (server->socket_type)
            tcp = server->socket_type == SOCK_STREAM ? ARES_TRUE : ARES_FALSE;
          ares_set_query_tcp (ordered_ares, tcp);

          ares_set_socket_configure_callback (
            ordered_ares,
            (!tcp && !opt.dns_tcp_fallback) ? ares_dns_udp_only_callback : NULL,
            NULL);

          if (ares_set_servers_csv (ordered_ares, server->address) == ARES_SUCCESS)
            answer = ares_lookup_dns (ordered_ares, host, family, &server_status);

          goto next_server;
        }

#ifndef HAVE_SSL
      /* When SSL/TLS is not available DoT cannot be used, DoH can still be
         used provided it does not have a HTTPS scheme. */
      if (use_tls)
        continue;
#endif

      /* DoH uses DNS ID zero. A retry keeps the original question ID. */
      unsigned short id = transport == DNS_DOH ? 0 : random_number (65536);
      int query_status = dns_create_query (host, family, id, opt.dns_edns,
                                           &edns_query, &edns_length);
      if (query_status == ARES_ENOTFOUND)
        {
          /* For .onion hosts, c-ares returns not found without lookup, which
             is accepted here. */
          *status = DNS_ANSWERED;
          return al;
        }
      if (query_status != ARES_SUCCESS)
        goto next_server;

      if (transport == DNS_DOH)
        {
          u = url_parse (server->address, NULL, NULL, false);
          if (!u)
            goto next_server;
          resolver_host = xstrdup (u->host);
          resolver_port = u->port;
        }
      else if (transport == DNS_DOT)
        {
          if (!dot_dns_server_parse (server->address, &resolver_host, &resolver_port))
            goto next_server;
        }
      else
        abort ();

      bool allow_cached_connection = transport == DNS_DOT || opt.doh_keep_alive;
      bool capture_failed = false;
      resolver_al = lookup_host_with_status (resolver_host, LH_SILENT, false,
                                             &capture_failed);
      if (capture_failed)
        server_status = DNS_CAPTURE_FAILED;
      if (!resolver_al)
        goto next_server;

      /* Loop over the resolved address data. */
      int start, end;
      int no_edns_index = -1;
      bool done_with_ips = false;
      address_list_get_bounds (resolver_al, &start, &end);
      for (int i = start; i < end && !done_with_ips; i++)
        {
          struct address_entry peer = resolver_al->entries[i];

          if (opt.dns_resolver_ip_policy != DNS_ANSWER_DEFAULT)
            {
              /* The same IP can be returned multiple times. */
              int j = start;
              while (j < i && !ip_address_equal (&resolver_al->entries[j].ip, &peer.ip))
                j++;
              if (j < i)
                continue;
            }

          const unsigned char *query = edns_query;
          unsigned char *plain_query = NULL;
          size_t query_length = edns_length;
          struct dns_message reply;
          char *content_type = NULL;
          char *response_body = NULL;
          int status_code;
          wgint response_length;

          /* Reuse a connection for the same configured entry and peer. */
          bool reused_connection = server->cached_socket >= 0
            && allow_cached_connection
            && ip_address_equal (&server->cached_peer.ip, &peer.ip);
          bool connection_close;
          bool retry_address = false;

          /* Switch timeout temporarily for this lookup. */
          double saved_connect_timeout = opt.connect_timeout;
          double saved_read_timeout = opt.read_timeout;
          bool changed_timeouts = false;
          if (opt.dns_timeout)
            {
              changed_timeouts = true;
              opt.connect_timeout = opt.dns_timeout;
              opt.read_timeout = opt.dns_timeout;
            }

          /* Initialize WARC data. */
          struct dns_warc_context warc = {0};
          ip_address warc_ip_buf;
          struct dns_warc_context *warc_request_response = NULL;

          int sock = -1;

          if (opt.warc_filename != NULL && opt.warc_dns_request_response)
            warc_request_response = &warc;

          xzero (reply);

          /* Previously no_edns_index may have been set to ignore EDNS on this
             address. */
          if (i == no_edns_index)
            {
              if (dns_create_query (host, family, id, false, &plain_query,
                                    &query_length) != ARES_SUCCESS)
                goto next_address;
              query = plain_query;
            }

          if (reused_connection)
            {
              sock = server->cached_socket;
              /* Preserve the DNS answer that gave the IP for this socket. */
              peer = server->cached_peer;
              /* Clear cached socket now, and set again later if caching continues. */
              server->cached_socket = -1;
            }
          else
            {
              sock = secure_dns_connect (&peer.ip, resolver_port,
                                         opt.bind_dns_address ? &bind_dns_ip : NULL,
                                         use_tls ? resolver_host : NULL);
              if (sock < 0)
                goto next_address;
            }

          /* Gather and set information about the connection for later WARC
             writing. */
          if (opt.warc_filename != NULL
              && (opt.warc_dns_request_response || opt.warc_dns_resource))
            {
#ifdef HAVE_SSL
              if (use_tls)
                {
                  /* For DoH, the response status line is the first protocol. */
                  int tls_index = transport == DNS_DOH ? 1 : 0;
                  warc.cipher_name = ssl_get_cipher_name (sock);
                  warc.protocol[tls_index] = warc_protocol_to_string (ssl_get_protocol (sock));
                }
#endif

              /* Collect general resolver connection information. */
              if (socket_ip_address (sock, &warc_ip_buf, ENDPOINT_PEER))
                warc.ip = &warc_ip_buf;
              else
                warc.ip = NULL;
              warc.transport = transport;
              if (peer.dns_record_id[0])
                warc.resolver_record_id = peer.dns_record_id;
              warc.doh_url = u;
              warc.authority.host = resolver_host;
              warc.authority.port = resolver_port;

              /* Initialize for writing a WARC record. */
              warc_timestamp (warc.timestamp_str, sizeof (warc.timestamp_str));
            }

          if (!secure_dns_send_query (sock, u, query, query_length,
                                      warc_request_response))
            {
              retry_address = reused_connection;
              goto next_address;
            }

          if (opt.warc_filename && opt.warc_dns_resource)
            dns_timing_start (&warc.timing);
          /* Write the WARC request record independently before the response. */
          if (warc_request_response && !warc_write_dns_request (&warc, query, query_length))
            {
              warc.failed = true;
              goto next_address;
            }

          if (!secure_dns_read_response (u, sock, &status_code, &warc.protocol[0],
                                         &content_type, &response_body, &response_length,
                                         &connection_close, warc_request_response))
            {
              retry_address = reused_connection;
              goto next_address;
            }
          if (warc.timing.timer)
            dns_timing_finish (&warc.timing);

          /* Match the reply and collect the addresses. */
          bool matched = response_body
            && dns_parse_reply (query, query_length, (unsigned char *) response_body,
                                response_length, &reply);
          if (!matched && !warc.response.tmp)
            goto next_address;

          /* Write the WARC DNS request/response and/or resource records. */
          if (opt.warc_filename && (opt.warc_dns_request_response || opt.warc_dns_resource))
            {
              char source_id[48];
              if (!warc_write_dns_reply (matched ? &reply : NULL, &warc, query, query_length,
                                         content_type, status_code, source_id))
                {
                  warc.failed = true;
                  goto next_address;
                }
              if (!matched)
                goto next_address;

              /* All addresses returned by one DNS reply have the same WARC
                 record ID. */
              if (reply.al)
                for (int j = 0; j < reply.al->count; j++)
                  memcpy (reply.al->entries[j].dns_record_id, source_id,
                          sizeof (reply.al->entries[j].dns_record_id));
            }

          /* The response is truncated. */
          if (reply.flags & ARES_FLAG_TC)
            goto next_address;

          /* Retry the address, but this time without EDNS. */
          if (opt.dns_edns_fallback && reply.retry_without_edns)
            {
              no_edns_index = i;
              retry_address = true;
              goto next_address;
            }

          /* Try the next resolver address on any DNS error except when
             we get an accepted empty response. */
          if (reply.rcode != ARES_RCODE_NOERROR
              && (reply.rcode != ARES_RCODE_NXDOMAIN || reply.al))
            goto next_address;

          server_status = DNS_ANSWERED;
          done_with_ips = accept_dns_answer (opt.dns_resolver_ip_policy, &answer, reply.al);
          reply.al = NULL;

          /* (Re)cache the connection. */
          if (allow_cached_connection
              && (transport == DNS_DOT || !connection_close))
            {
              fd_close (server->cached_socket);
              server->cached_socket = sock;
              server->cached_peer = peer;
              sock = -1;
            }

next_address:
          ptimer_destroy (warc.timing.timer);
          if (warc.failed)
            {
              server_status = DNS_CAPTURE_FAILED;
              done_with_ips = true;
            }
          if (changed_timeouts)
            {
              opt.connect_timeout = saved_connect_timeout;
              opt.read_timeout = saved_read_timeout;
            }
          dns_message_release (&reply);
          if (warc.request.tmp != NULL)
            fclose (warc.request.tmp);
          if (warc.response.tmp != NULL)
            fclose (warc.response.tmp);
          xfree (warc.request.url);
          ares_free_string (plain_query);
          xfree (content_type);
          xfree (response_body);
          fd_close (sock);

          if (retry_address)
            i--;
        }

next_server:
      ares_free_string (edns_query);
      url_free (u);
      if (resolver_al)
        address_list_release (resolver_al);
      xfree (resolver_host);

      if (server_status == DNS_RETRY)
        continue;
      *status = server_status;
      if (server_status == DNS_CAPTURE_FAILED)
        {
          if (answer)
            address_list_release (answer);
          if (al)
            address_list_release (al);
          al = NULL;
          break;
        }
      if (accept_dns_answer (policy, &al, answer))
        break;
    }

  return al;
}

static struct address_list *
ares_lookup_host (ares_channel channel, const char *host, int family,
                  enum dns_lookup_status *status)
{
  struct ares_host_result v4 = {0};
  struct ares_host_result v6 = {0};

#ifdef ENABLE_IPV6
  if (!opt.ipv6_only && family != AF_INET6)
#endif
    ares_gethostbyname (channel, host, AF_INET,
                        ares_hostbyname_callback, &v4);
#ifdef ENABLE_IPV6
  if (!opt.ipv4_only && family != AF_INET)
    ares_gethostbyname (channel, host, AF_INET6,
                        ares_hostbyname_callback, &v6);
#endif
  wait_ares (channel);

  if (status)
    *status = (v4.retry || v6.retry) ? DNS_RETRY : DNS_ANSWERED;
  if (v4.al && v6.al)
    return merge_address_lists (v4.al, v6.al);
  return v4.al ? v4.al : v6.al;
}

struct ares_raw_request
{
  struct ares_raw_request *next;
  ares_socket_t socket;
  size_t remaining; /* Bytes left on the socket. */
  unsigned char *data;
  size_t length;
  ip_address ip;
  struct dns_warc_context warc;
};

struct ares_raw_capture
{
  struct ares_raw_request *pending;
  struct {
    bool unusable;
    char record_id[48];
  } last_reply[2]; /* For IPV4 and IPv6. */
  bool failed;
};

static void
ares_raw_remove (struct ares_raw_request **slot)
{
  struct ares_raw_request *raw = *slot;
  *slot = raw->next;
  ptimer_destroy (raw->warc.timing.timer);
  xfree (raw->warc.request.url);
  xfree (raw->data);
  xfree (raw);
}

/* c-ares reports how many bytes it wrote to SOCKET, or zero when it closes.
   Several requests can share the same socket. */
static void
ares_dns_write_progress_callback (void *arg, ares_socket_t socket, size_t count,
                                  ares_bool_t tcp, const struct sockaddr *peer)
{
  struct ares_raw_capture *capture = arg;

  if (count == 0)
    {
      struct ares_raw_request **slot = &capture->pending;
      while (*slot)
        if ((*slot)->socket == socket)
          ares_raw_remove (slot);
        else
          slot = &(*slot)->next;
      return;
    }

  if (capture->failed)
    return;

  for (struct ares_raw_request *raw = capture->pending; raw; raw = raw->next)
    if (raw->socket == socket && raw->remaining && raw->remaining <= count)
      {
        warc_timestamp (raw->warc.timestamp_str, sizeof (raw->warc.timestamp_str));
        if (opt.warc_dns_resource)
          dns_timing_start (&raw->warc.timing);
      }

  for (struct ares_raw_request *raw = capture->pending; raw; raw = raw->next)
    {
      if (raw->socket != socket || raw->remaining == 0)
        continue;
      if (raw->remaining > count)
        {
          raw->remaining -= count;
          continue;
        }
      raw->remaining = 0;
#ifndef ENABLE_IPV6
      if (peer->sa_family != AF_INET)
        {
          capture->failed = true;
          return;
        }
#endif
      struct dns_warc_context *warc = &raw->warc;
      sockaddr_get_data (peer, &raw->ip, &warc->authority.port);
      warc->ip = &raw->ip;
      warc->transport = DNS_RAW;
      warc->protocol[0] = tcp ? "tcp" : "udp";

      if (opt.warc_dns_request_response
          && !warc_write_dns_request (warc, raw->data, raw->length))
        {
          capture->failed = true;
          return;
        }
    }
}

/* Save a queued DNS request, or match a reply to the request. */
static void
ares_dns_message_callback (void *arg, ares_socket_t socket,
                           const unsigned char *buf,
                           size_t len, size_t queued)
{
  struct ares_raw_capture *capture = arg;
  struct ares_raw_request **slot = &capture->pending;

  if (capture->failed)
    return;

  if (queued)
    {
      while (*slot)
        slot = &(*slot)->next;
      struct ares_raw_request *raw = xnew0 (struct ares_raw_request);
      raw->socket = socket;
      raw->remaining = queued;
      raw->data = xmemdup (buf, len);
      raw->length = len;
      *slot = raw;
      return;
    }

  /* Match the DNS ID (first two bytes) to a previously fully sent request. */
  struct ares_raw_request **match = NULL;
  while (*slot)
    {
      struct ares_raw_request *raw = *slot;
      if (raw->socket == socket && raw->remaining == 0
          && memcmp (raw->data, buf, 2) == 0)
        {
          /* There can only be one request per reply. */
          if (match)
            {
              capture->failed = true;
              return;
            }
          match = slot;
        }
      slot = &raw->next;
    }

  if (!match)
    {
      capture->failed = true;
      return;
    }

  struct ares_raw_request *raw = *match;
  struct dns_message reply;

  if (raw->warc.timing.timer)
    dns_timing_finish (&raw->warc.timing);

  if (!dns_parse_reply (raw->data, raw->length, buf, len, &reply))
    capture->failed = true;
  else
    {
      int family = reply.family != AF_INET;
      char *source_id = capture->last_reply[family].record_id;
      if (!warc_write_dns_reply (&reply, &raw->warc, raw->data, raw->length,
                                 NULL, -1, source_id))
        capture->failed = true;

      /* A truncated reply can contain addresses, which are marked unusable. */
      capture->last_reply[family].unusable = reply.rcode != ARES_RCODE_NOERROR
                                             || (reply.flags & ARES_FLAG_TC);

      if (!reply.al)
        source_id[0] = '\0';
    }

  dns_message_release (&reply);
  ares_raw_remove (match);
}

/* Capture the lookup attempts and link addresses to the right answers. */
static struct address_list *
ares_lookup_dns (ares_channel channel, const char *host, int lookup_family,
                 enum dns_lookup_status *status)
{
  if (!opt.warc_filename || !(opt.warc_dns_request_response || opt.warc_dns_resource))
    return ares_lookup_host (channel, host, lookup_family, status);

  struct ares_raw_capture capture = {0};
  ares_set_dns_message_callbacks (channel, ares_dns_message_callback,
                                  ares_dns_write_progress_callback, &capture);
  struct address_list *al = ares_lookup_host (channel, host, lookup_family, status);
  ares_set_dns_message_callbacks (channel, NULL, NULL, NULL);
  while (capture.pending)
    ares_raw_remove (&capture.pending);

  if (al && !capture.failed)
    {
      int count = 0;

      /* If captured worked and addresses were returned, take out the unusable
         ones, for example due to truncated replies. */
      for (int i = 0; i < al->count; i++)
        {
          int family = al->entries[i].ip.family != AF_INET;

          if (capture.last_reply[family].unusable)
            continue;

          al->entries[count].ip = al->entries[i].ip;
          memcpy (al->entries[count].dns_record_id, capture.last_reply[family].record_id,
                  sizeof (al->entries[count].dns_record_id));
          count++;
        }
      al->count = count;
    }

  if (capture.failed)
    *status = DNS_CAPTURE_FAILED;

  if (al && (capture.failed || al->count == 0))
    {
      address_list_release (al);
      al = NULL;
    }

  return al;
}

/* Lookup through ordered DNS server list for each family separately. */
static struct address_list *
ordered_dns_lookup_host (const char *host, enum host_cache cache,
                         enum dns_policy policy, enum dns_lookup_status *status)
{
#ifdef ENABLE_IPV6
  struct address_list *al4 = NULL;
  struct address_list *al6 = NULL;
  enum dns_lookup_status status4 = DNS_ANSWERED;

  if (!opt.ipv6_only)
    al4 = ordered_dns_lookup (host, AF_INET, cache, policy, &status4);
  *status = status4;
  if (status4 == DNS_CAPTURE_FAILED)
    return NULL;

  if (!opt.ipv4_only)
    {
      al6 = ordered_dns_lookup (host, AF_INET6, cache, policy, status);
      if (*status == DNS_CAPTURE_FAILED)
        {
          if (al4)
            address_list_release (al4);
          return NULL;
        }
      if (*status == DNS_ANSWERED && status4 == DNS_RETRY)
        *status = DNS_RETRY;
    }

  if (al4 && al6)
    return merge_address_lists (al4, al6);
  if (al4)
    return al4;
  return al6;
#else
  return ordered_dns_lookup (host, AF_INET, cache, policy, status);
#endif
}

#endif /* HAVE_LIBCARES */

/* Look up HOST in DNS and return a list of IP addresses.

   This function caches its result so that, if the same host is passed
   the second time, the addresses are returned without DNS lookup.
   (Use LH_REFRESH to force lookup, or set opt.dns_cache to 0 to
   globally disable caching.)

   The addresses are first shuffled if opt.shuffle_dns is set.
   The order of the returned addresses is affected by the setting of
   opt.prefer_family: if it is set to prefer_ipv4, IPv4 addresses are
   placed at the beginning; if it is prefer_ipv6, IPv6 ones are placed
   at the beginning; otherwise, the order is left intact.  The
   relative order of addresses with the same family is left
   undisturbed in either case.  Subnet preferences are applied last,
   also using a stable sort.

   FLAGS can be a combination of:
     LH_SILENT  - don't print the "resolving ... done" messages.
     LH_BIND    - resolve addresses for use with bind, which under
                  IPv6 means to use AI_PASSIVE flag to getaddrinfo.
                  Passive lookups are not cached under IPv6.
     LH_REFRESH - if HOST is cached, remove the entry from the cache
                  and resolve it anew.  */

static struct address_list *
lookup_host_with_status (const char *host, int flags, bool allow_doh,
                         bool *capture_failed _GL_UNUSED)
{
  struct address_list *al;
  bool silent = !!(flags & LH_SILENT);
  bool use_cache;
  enum host_cache cache = DOWNLOAD_CACHE;
  bool numeric_address = false;
  double timeout = opt.dns_timeout;

#ifdef HAVE_LIBCARES
  if (!allow_doh)
    cache = (bootstrap_ares && !is_valid_ip_address (host))
            ? EXPLICIT_BOOTSTRAP_CACHE : BOOTSTRAP_CACHE;
#endif

  /* Allow the Lua script to override the hostname. */
  const char *alternative_host = luahooks_lookup_host (host);
  char lua_host[256];
  if (alternative_host)
    {
      snprintf (lua_host, sizeof (lua_host), "%s", alternative_host);
      host = lua_host;
    }

#ifndef ENABLE_IPV6
  /* If we're not using getaddrinfo, first check if HOST specifies a
     numeric IPv4 address.  Some implementations of gethostbyname
     (e.g. the Ultrix one and possibly Winsock) don't accept
     dotted-decimal IPv4 addresses.  */
  {
    uint32_t addr_ipv4 = (uint32_t)inet_addr (host);
    if (addr_ipv4 != (uint32_t) -1)
      {
        /* No need to cache host->addr relation, just return the
           address.  */
        char *vec[2];
        vec[0] = (char *)&addr_ipv4;
        vec[1] = NULL;
        return address_list_from_ipv4_addresses (vec);
      }
  }
#else  /* ENABLE_IPV6 */
  /* If we're using getaddrinfo, at least check whether the address is
     already numeric, in which case there is no need to print the
     "Resolving..." output.  (This comes at no additional cost since
     the is_valid_ipv*_address are already required for
     url_parse.)  */
  {
    const char *end = host + strlen (host);
    if (is_valid_ipv4_address (host, end) || is_valid_ipv6_address (host, end))
      numeric_address = true;
  }
#endif

  /* Cache is normally on, but can be turned off with --no-dns-cache.
     Don't cache passive lookups under IPv6.  */
  use_cache = opt.dns_cache;
#ifdef ENABLE_IPV6
  if ((flags & LH_BIND) || numeric_address)
    use_cache = false;
#endif

  /* Try to find the host in the cache so we don't need to talk to the
     resolver.  If LH_REFRESH is requested, remove HOST from the cache
     instead.  */
  if (use_cache)
    {
      if (!(flags & LH_REFRESH))
        {
          al = cache_query (cache, host);
          if (al)
            {
              if (opt.rotate_dns)
                address_list_rotate (al);
              return al;
            }
        }
      else
        cache_remove (cache, host);
    }

  /* No luck with the cache; resolve HOST. */

  if (!silent && !numeric_address)
    {
      char *str = NULL, *name;

      if (opt.enable_iri && (name = idn_decode ((char *) host)) != NULL)
        {
          str = aprintf ("%s (%s)", name, host);
          xfree (name);
        }

      logprintf (LOG_VERBOSE, _("Resolving %s... "),
                 quotearg_style (escape_quoting_style, str ? str : host));

      xfree (str);
    }

  al = NULL;

#ifdef HAVE_LIBCARES
  if (ares && !numeric_address)
    {
      enum host_cache servers = (flags & LH_BIND) ? BOOTSTRAP_CACHE : cache;
      ares_channel channel = servers == EXPLICIT_BOOTSTRAP_CACHE ? bootstrap_ares : ares;
      enum dns_policy policy = DNS_ANSWER_DEFAULT;
      if (!(flags & LH_BIND))
        policy = allow_doh ? opt.dns_resolver_policy : opt.dns_bootstrap_policy;

      /* Loop through the lookup methods. */
      for (size_t lookup_i = 0; !al && opt.host_lookups[lookup_i]; lookup_i++)
        {
          if (strcasecmp (opt.host_lookups[lookup_i], "hosts") == 0)
            al = ares_lookup_host (hosts_ares, host, AF_UNSPEC, NULL);
          else
            {
              enum dns_lookup_status status;
              if (dns_lists[servers].ordered || policy != DNS_ANSWER_DEFAULT)
                al = ordered_dns_lookup_host (host, servers, policy, &status);
              else
                al = ares_lookup_dns (channel, host, AF_UNSPEC, &status);

              if (status == DNS_CAPTURE_FAILED)
                {
                  if (capture_failed)
                    *capture_failed = true;
                  else
                    logprintf (LOG_NOTQUIET, _("DNS WARC writing failed while resolving %s.\n"),
                               quote (host));
                  return NULL;
                }
              if (!al && status == DNS_RETRY && servers == DOWNLOAD_CACHE
                  && secure_only && !opt.host_lookups[lookup_i + 1])
                {
                  if (!silent)
                    logprintf (LOG_VERBOSE, _ ("failed: secure DNS lookup failed.\n"));
                  return NULL;
                }
            }
        }
    }
#endif /* HAVE_LIBCARES */
#ifdef ENABLE_IPV6
  if (!al
#ifdef HAVE_LIBCARES
      && (!ares || numeric_address)
#endif
     )
    {
      int err;
      struct addrinfo hints, *res;

      xzero (hints);
      hints.ai_socktype = SOCK_STREAM;
      if (opt.ipv4_only)
        hints.ai_family = AF_INET;
      else if (opt.ipv6_only)
        hints.ai_family = AF_INET6;
      else
        /* We tried using AI_ADDRCONFIG, but removed it because: it
           misinterprets IPv6 loopbacks, it is broken on AIX 5.1, and
           it's unneeded since we sort the addresses anyway.  */
        hints.ai_family = AF_UNSPEC;

      if (flags & LH_BIND)
        hints.ai_flags |= AI_PASSIVE;

#ifdef AI_NUMERICHOST
      if (numeric_address)
        {
          /* Where available, the AI_NUMERICHOST hint can prevent costly
             access to DNS servers.  */
          hints.ai_flags |= AI_NUMERICHOST;
          timeout = 0; /* no timeout needed when "resolving"
                                   numeric hosts -- avoid setting up
                                   signal handlers and such. */
        }
#endif

      err = getaddrinfo_with_timeout (host, NULL, &hints, &res, timeout);

      if (err != 0 || res == NULL)
        {
          if (!silent)
            logprintf (LOG_VERBOSE, _ ("failed: %s.\n"),
                       err != EAI_SYSTEM ? gai_strerror (err) : strerror (errno));
          return NULL;
        }
      al = address_list_from_addrinfo (res);
      freeaddrinfo (res);
    }

  if (!al)
    {
      logprintf (LOG_VERBOSE,
                 _ ("failed: No IPv4/IPv6 addresses for host.\n"));
      return NULL;
    }

#else  /* not ENABLE_IPV6 */
  if (!al
#ifdef HAVE_LIBCARES
      && !ares
#endif
     )
    {
      struct hostent *hptr = gethostbyname_with_timeout (host, timeout);
      if (!hptr)
        {
          if (!silent)
            {
              if (errno != ETIMEDOUT)
                logprintf (LOG_VERBOSE, _ ("failed: %s.\n"),
                           host_errstr (h_errno));
              else
                logputs (LOG_VERBOSE, _ ("failed: timed out.\n"));
            }
          return NULL;
        }
      /* Do older systems have h_addr_list?  */
      al = address_list_from_ipv4_addresses (hptr->h_addr_list);
    }

  if (!al)
    {
      if (!silent)
        logprintf (LOG_VERBOSE, _ ("failed: No IPv4 addresses for host.\n"));
      return NULL;
    }
#endif /* not ENABLE_IPV6 */

  /* Shuffle addresses before applying preferences. */
  if (opt.shuffle_dns)
    for (int i = 1; i < al->count; i++)
      {
        int j = random_number (i + 1);
        struct address_entry tmp = al->entries[i];

        al->entries[i] = al->entries[j];
        al->entries[j] = tmp;
      }

#ifdef ENABLE_IPV6
  /* Reorder the possible shuffled addresses according to --prefer-family
     so the right family comes first.  */
  if (al->count > 1 && opt.prefer_family != prefer_none)
    stable_sort (al->entries, al->count, sizeof (*al->entries),
                 opt.prefer_family == prefer_ipv4
                 ? cmp_prefer_ipv4 : cmp_prefer_ipv6);
#endif

  /* Reorder addresses so that those matching --prefer-subnets come
     first and those matching --defer-subnets come last.  */
  if (al->count > 1
      && (preferred_subnets_list != NULL || deferred_subnets_list != NULL))
    stable_sort (al->entries, al->count, sizeof (*al->entries),
                 cmp_prefer_subnets);

  /* Print the addresses determined by DNS lookup, but no more than
     three if show_all_dns_entries is not specified.  */
  if (!silent && !numeric_address)
    {
      int i;
      int printmax = al->count;

      if (!opt.show_all_dns_entries && printmax > 3)
          printmax = 3;

      for (i = 0; i < printmax; i++)
        {
          logputs (LOG_VERBOSE, print_address (&al->entries[i].ip));
          if (i < printmax - 1)
            logputs (LOG_VERBOSE, ", ");
        }
      if (printmax != al->count)
        logputs (LOG_VERBOSE, ", ...");
      logputs (LOG_VERBOSE, "\n");
    }

  /* Cache the lookup information. */
  if (use_cache)
    cache_store (cache, host, al);

  return al;
}

struct address_list *
lookup_host (const char *host, int flags)
{
  return lookup_host_with_status (host, flags, true, NULL);
}

/* Determine whether a URL is acceptable to be followed, according to
   a list of domains to accept.  */
bool
accept_domain (struct url *u)
{
  assert (u->host != NULL);
  if (opt.domains)
    {
      if (!sufmatch ((const char **)opt.domains, u->host))
        return false;
    }
  if (opt.exclude_domains)
    {
      if (sufmatch ((const char **)opt.exclude_domains, u->host))
        return false;
    }
  return true;
}

/* Check whether WHAT is matched in LIST, each element of LIST being a
   pattern to match WHAT against, using backward matching (see
   match_backwards() in utils.c).

   If an element of LIST matched, 1 is returned, 0 otherwise.  */
bool
sufmatch (const char **list, const char *what)
{
  int i, j, k, lw;

  lw = strlen (what);

  for (i = 0; list[i]; i++)
    {
      j = strlen (list[i]);
      if (lw < j)
        continue; /* what is no (sub)domain of list[i] */

      for (k = lw; j >= 0 && k >= 0; j--, k--)
        if (c_tolower (list[i][j]) != c_tolower (what[k]))
          break;

      /* Domain or subdomain match
       * k == -1: exact match
       * k >= 0 && what[k] == '.': subdomain match
       * k >= 0 && list[i][0] == '.': dot-prefixed subdomain match
       */
      if (j == -1 && (k == -1 || what[k] == '.' || list[i][0] == '.'))
        return true;
    }

  return false;
}

#if defined DEBUG_MALLOC || defined TESTING
static void
free_subnets_list (subnets_list **subs)
{
  if (*subs != NULL)
    {
      xfree ((*subs)->subnets);
      xfree (*subs);
    }
}

void
host_cleanup (void)
{
#ifdef HAVE_LIBCARES
  dns_request_options_cleanup ();

  for (size_t n = 0; n < countof (dns_lists); n++)
    {
      for (size_t i = 0; i < dns_lists[n].count; i++)
        {
          struct dns_server *server = &dns_lists[n].entries[i];
          fd_close (server->cached_socket);
          xfree (server->address);
        }
      xfree (dns_lists[n].entries);
      xzero (dns_lists[n]);
    }

  ares_destroy (hosts_ares);
  hosts_ares = NULL;
  ares_destroy (ordered_ares);
  ordered_ares = NULL;
  ares_destroy (bootstrap_ares);
  bootstrap_ares = NULL;
  ares_destroy (ares);
  ares = NULL;
  ares_library_cleanup ();
#endif

  for (size_t i = 0; i < countof (address_caches); i++)
    {
      hash_table_iterator iter;
      if (!address_caches[i])
        continue;
      for (hash_table_iterate (address_caches[i], &iter);
           hash_table_iter_next (&iter);
           )
        {
          char *host = iter.key;
          struct address_list *al = iter.value;
          xfree (host);
          assert (al->refcount == 1);
          address_list_delete (al);
        }
      hash_table_destroy (address_caches[i]);
      address_caches[i] = NULL;
    }

  free_subnets_list (&reserved_subnets_list);
  free_subnets_list (&accepted_subnets_list);
  free_subnets_list (&preferred_subnets_list);
  free_subnets_list (&deferred_subnets_list);
  free_subnets_list (&rejected_subnets_list);
}
#endif

bool
is_valid_ip_address (const char *name)
{
  const char *endp;

  endp = name + strlen(name);
  if (is_valid_ipv4_address (name, endp))
    return true;
#ifdef ENABLE_IPV6
  if (is_valid_ipv6_address (name, endp))
    return true;
#endif
  return false;
}

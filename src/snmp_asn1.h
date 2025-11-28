#ifndef SNMP_ASN1_H
#define SNMP_ASN1_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef struct {
    uint8_t *data;
    size_t len;
} buf_t;

/* ASN.1 / SNMP Constants */
#define SNMP_VER1            0x00
#define ASN1_INT             0x02
#define ASN1_OCTSTR          0x04
#define ASN1_OID             0x06
#define ASN1_NULL            0x05
#define ASN1_SEQ             0x30
#define SNMP_GETREQUEST      0xA0
#define SNMP_GETNEXTREQUEST  0xA1
#define SNMP_GETRESPONSE     0xA2
#define SNMP_SETREQUEST      0xA3
#define SNMP_TRAP            0xA4
#define SNMP_COUNTER         0x41
#define SNMP_GAUGE           0x42
#define SNMP_TIMETICKS       0x43
#define SNMP_IPADDR          0x40
#define SNMP_OPAQUE          0x44
#define SNMP_NSAPADDR        0x45

/* Error Codes */
#define SNMP_ERR_NOERROR        0x00
#define SNMP_ERR_TOOBIG         0x01
#define SNMP_ERR_NOSUCHNAME     0x02
#define SNMP_ERR_BADVALUE       0x03
#define SNMP_ERR_READONLY       0x04
#define SNMP_ERR_GENERR         0x05

/* Traps */
#define SNMP_TRAP_COLDSTART     0x0
#define SNMP_TRAP_WARMSTART     0x1
#define SNMP_TRAP_LINKDOWN      0x2
#define SNMP_TRAP_LINKUP        0x3
#define SNMP_TRAP_AUTHFAIL      0x4
#define SNMP_TRAP_EGPNEIGHLOSS  0x5

buf_t tobytes_tv(uint8_t t, const char *v_str, int v_int);
buf_t tobytes_len(size_t l);

int frombytes_lenat(uint8_t *b, size_t ptr, size_t *length, size_t *header_len);
int frombytes_tvat(uint8_t *b, size_t ptr, size_t *next_ptr, uint8_t *out_type, char **out_value);

#endif

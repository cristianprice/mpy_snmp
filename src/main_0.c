#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Write TLV */
size_t put_tlv(uint8_t *buf, uint8_t tag, uint8_t *v, size_t len)
{
    buf[0] = tag;
    buf[1] = len;
    memcpy(buf + 2, v, len);
    return 2 + len;
}

/* Encode INTEGER */
size_t put_int(uint8_t *buf, int value)
{
    uint8_t v[4];
    v[0] = (value >> 24) & 0xFF;
    v[1] = (value >> 16) & 0xFF;
    v[2] = (value >> 8) & 0xFF;
    v[3] = (value) & 0xFF;

    /* ASN.1 INTEGER = 0x02 */
    return put_tlv(buf, 0x02, v + 3, 1);
}

/* Encode OCTET STRING */
size_t put_octet(uint8_t *buf, const char *s)
{
    return put_tlv(buf, 0x04, (uint8_t *)s, strlen(s));
}

/* Encode OID from dotted string */
size_t put_oid(uint8_t *buf, const char *text)
{
    uint8_t temp[32];
    int a, b;
    const char *p = text;

    sscanf(p, "%d.%d", &a, &b);
    temp[0] = 40 * a + b;

    size_t k = 1;
    p = strchr(p, '.') + 1;
    p = strchr(p, '.') + 1;

    while (*p)
    {
        int v = atoi(p);
        temp[k++] = v;
        p = strchr(p, '.');
        if (!p)
            break;
        p++;
    }

    return put_tlv(buf, 0x06, temp, k);
}

/* Encode IP address */
size_t put_ip(uint8_t *buf, const char *ip)
{
    uint8_t v[4];
    sscanf(ip, "%hhu.%hhu.%hhu.%hhu", &v[0], &v[1], &v[2], &v[3]);
    return put_tlv(buf, 0x40, v, 4);
}

/* Encode SEQUENCE */
size_t wrap_seq(uint8_t *buf, uint8_t *inner, size_t len)
{
    buf[0] = 0x30;
    buf[1] = len;
    memcpy(buf + 2, inner, len);
    return 2 + len;
}

int main()
{
    uint8_t vb[256];
    size_t vb_len = 0;

    /* ------------------------- VarBind 1 ------------------------- */
    {
        uint8_t oid[64];
        uint8_t val[64];
        size_t ln1 = put_oid(oid, "1.3.6.1.2.1.1.5.0");
        size_t ln2 = put_octet(val, "Trap Example");

        uint8_t seq[128];
        size_t ln = 0;
        memcpy(seq + ln, oid, ln1);
        ln += ln1;
        memcpy(seq + ln, val, ln2);
        ln += ln2;

        vb_len += wrap_seq(vb + vb_len, seq, ln);
    }

    /* ------------------------- VarBind 2 ------------------------- */
    {
        uint8_t oid[64];
        uint8_t val[64];
        size_t ln1 = put_oid(oid, "1.3.6.1.2.1.1.1.0");
        size_t ln2 = put_int(val, 1234);

        uint8_t seq[128];
        size_t ln = 0;
        memcpy(seq + ln, oid, ln1);
        ln += ln1;
        memcpy(seq + ln, val, ln2);
        ln += ln2;

        vb_len += wrap_seq(vb + vb_len, seq, ln);
    }

    /* ------------------------- VarBind 3 ------------------------- */
    {
        uint8_t oid[64];
        uint8_t val[64];
        size_t ln1 = put_oid(oid, "1.3.6.1.2.1.1.4.0");
        size_t ln2 = put_oid(val, "1.3.6.1.4.1");

        uint8_t seq[128];
        size_t ln = 0;
        memcpy(seq + ln, oid, ln1);
        ln += ln1;
        memcpy(seq + ln, val, ln2);
        ln += ln2;

        vb_len += wrap_seq(vb + vb_len, seq, ln);
    }

    /* Wrap varbind list */
    uint8_t vb_list[300];
    size_t vbl = wrap_seq(vb_list, vb, vb_len);

    /* ----------------------- Build Trap PDU ---------------------- */
    uint8_t trap[512];
    size_t tl = 0;

    tl += put_oid(trap + tl, "1.3.6.1.4.1"); // enterprise
    tl += put_ip(trap + tl, "192.168.1.10"); // agent address
    tl += put_int(trap + tl, 3);             // generic trap = linkUp
    tl += put_int(trap + tl, 0);             // specific trap
    tl += put_int(trap + tl, 556677);        // timeticks
    memcpy(trap + tl, vb_list, vbl);
    tl += vbl;

    /* Wrap as TRAP-PDU (A4) */
    uint8_t trap_pdu[600];
    trap_pdu[0] = 0xA4; // tag
    trap_pdu[1] = tl;   // length
    memcpy(trap_pdu + 2, trap, tl);
    size_t tp_len = 2 + tl;

    /* --------------------- Final SNMP message -------------------- */
    uint8_t msg[700];
    size_t ml = 0;

    ml += put_int(msg + ml, 0);          // version
    ml += put_octet(msg + ml, "public"); // community
    memcpy(msg + ml, trap_pdu, tp_len);
    ml += tp_len;

    uint8_t final[800];
    size_t fl = wrap_seq(final, msg, ml);

    /* --------------------- Print final packet -------------------- */

    printf("Encoded SNMPv1 Trap (%zu bytes):\n", fl);
    for (size_t i = 0; i < fl; i++)
    {
        printf("%02X ", final[i]);
        if ((i + 1) % 16 == 0)
            printf("\n");
    }
    printf("\n");

    return 0;
}

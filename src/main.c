#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/********************************************************************
 * TLV Encoding Helpers
 *******************************************************************/
size_t put_tlv(uint8_t *buf, uint8_t tag, uint8_t *v, size_t len)
{
    buf[0] = tag;
    buf[1] = len;
    memcpy(buf + 2, v, len);
    return 2 + len;
}

size_t put_int(uint8_t *buf, int value)
{
    uint8_t v[4];
    v[0] = (value >> 24) & 0xFF;
    v[1] = (value >> 16) & 0xFF;
    v[2] = (value >> 8) & 0xFF;
    v[3] = (value) & 0xFF;

    return put_tlv(buf, 0x02, v + 3, 1); // encode as 1–byte int
}

size_t put_octet(uint8_t *buf, const char *s)
{
    return put_tlv(buf, 0x04, (uint8_t *)s, strlen(s));
}

/* Encode dotted-notation OID */
size_t put_oid(uint8_t *buf, const char *text)
{
    uint8_t temp[64];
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

size_t put_ip(uint8_t *buf, const char *ip)
{
    uint8_t v[4];
    sscanf(ip, "%hhu.%hhu.%hhu.%hhu", &v[0], &v[1], &v[2], &v[3]);
    return put_tlv(buf, 0x40, v, 4);
}

size_t wrap_seq(uint8_t *buf, uint8_t *inner, size_t len)
{
    buf[0] = 0x30;
    buf[1] = len;
    memcpy(buf + 2, inner, len);
    return 2 + len;
}

/********************************************************************
 * Decoding Helpers
 *******************************************************************/
uint8_t get_tag(uint8_t *buf, size_t *p)
{
    return buf[(*p)++];
}

size_t get_len(uint8_t *buf, size_t *p)
{
    return buf[(*p)++];
}

int decode_int(uint8_t *buf, size_t *p)
{
    uint8_t tag = get_tag(buf, p);
    size_t len = get_len(buf, p);
    return buf[(*p)++];
}

char *decode_octet(uint8_t *buf, size_t *p)
{
    uint8_t tag = get_tag(buf, p);
    size_t len = get_len(buf, p);

    char *s = malloc(len + 1);
    memcpy(s, buf + *p, len);
    s[len] = 0;

    *p += len;
    return s;
}

/* Very simple OID decoder */
char *decode_oid(uint8_t *buf, size_t *p)
{
    uint8_t tag = get_tag(buf, p);
    size_t len = get_len(buf, p);

    uint8_t first = buf[(*p)++];
    int a = first / 40;
    int b = first % 40;

    char *result = malloc(128);
    sprintf(result, "%d.%d", a, b);

    for (size_t i = 1; i < len; i++)
    {
        char tmp[16];
        sprintf(tmp, ".%d", buf[*p]);
        strcat(result, tmp);
        (*p)++;
    }
    return result;
}

/* IP address decoding */
char *decode_ip(uint8_t *buf, size_t *p)
{
    uint8_t tag = get_tag(buf, p);
    size_t len = get_len(buf, p);

    char *ip = malloc(32);
    sprintf(ip, "%d.%d.%d.%d", buf[*p], buf[*p + 1], buf[*p + 2], buf[*p + 3]);
    *p += 4;
    return ip;
}

/********************************************************************
 * Main Program: Encode + Decode Trap
 *******************************************************************/
int main()
{
    printf("=== SNMP TRAP ENCODE + DECODE ===\n\n");

    uint8_t vb[256];
    size_t vb_len = 0;

    /* -------- VarBind #1: OCTET STRING -------- */
    {
        uint8_t oid[64], val[64];
        size_t o1 = put_oid(oid, "1.3.6.1.2.1.1.5.0");
        size_t v1 = put_octet(val, "Trap Example");

        uint8_t pair[128];
        size_t len = 0;

        memcpy(pair + len, oid, o1);
        len += o1;
        memcpy(pair + len, val, v1);
        len += v1;

        vb_len += wrap_seq(vb + vb_len, pair, len);
    }

    /* -------- VarBind #2: INTEGER -------- */
    {
        uint8_t oid[64], val[64];
        size_t o1 = put_oid(oid, "1.3.6.1.2.1.1.1.0");
        size_t v1 = put_int(val, 1234);

        uint8_t pair[128];
        size_t len = 0;

        memcpy(pair + len, oid, o1);
        len += o1;
        memcpy(pair + len, val, v1);
        len += v1;

        vb_len += wrap_seq(vb + vb_len, pair, len);
    }

    /* -------- VarBind #3: OID -------- */
    {
        uint8_t oid[64], val[64];
        size_t o1 = put_oid(oid, "1.3.6.1.2.1.1.4.0");
        size_t v1 = put_oid(val, "1.3.6.1.4.1");

        uint8_t pair[128];
        size_t len = 0;

        memcpy(pair + len, oid, o1);
        len += o1;
        memcpy(pair + len, val, v1);
        len += v1;

        vb_len += wrap_seq(vb + vb_len, pair, len);
    }

    uint8_t vb_list[300];
    size_t vbl = wrap_seq(vb_list, vb, vb_len);

    /* ---------------- Trap PDU ---------------- */
    uint8_t trap[600];
    size_t tl = 0;

    tl += put_oid(trap + tl, "1.3.6.1.4.1"); // enterprise
    tl += put_ip(trap + tl, "192.168.1.10"); // agent addr
    tl += put_int(trap + tl, 3);             // generic trap = linkUp
    tl += put_int(trap + tl, 0);             // specific trap
    tl += put_int(trap + tl, 556677);        // timestamp
    memcpy(trap + tl, vb_list, vbl);
    tl += vbl;

    uint8_t trap_pdu[700];
    trap_pdu[0] = 0xA4;
    trap_pdu[1] = tl;
    memcpy(trap_pdu + 2, trap, tl);
    size_t tp_len = 2 + tl;

    /* -------------- Final SNMP message ------------- */
    uint8_t msg[800];
    size_t ml = 0;

    ml += put_int(msg + ml, 0);          // version
    ml += put_octet(msg + ml, "public"); // community
    memcpy(msg + ml, trap_pdu, tp_len);
    ml += tp_len;

    uint8_t final[900];
    size_t fl = wrap_seq(final, msg, ml);

    printf("Encoded SNMPv1 Trap (%zu bytes):\n", fl);
    for (size_t i = 0; i < fl; i++)
        printf("%02X ", final[i]);
    printf("\n\n");

    /********************************************************************
     * Decoding
     *******************************************************************/
    printf("=== BEGIN DECODE ===\n\n");

    size_t p = 0;
    get_tag(final, &p); // SEQ
    get_len(final, &p);

    int version = decode_int(final, &p);
    char *community = decode_octet(final, &p);

    printf("Version: %d\n", version);
    printf("Community: %s\n", community);
    free(community);

    /* Trap PDU */
    uint8_t pdu_tag = get_tag(final, &p); // A4
    size_t pdu_len = get_len(final, &p);

    printf("PDU Tag: 0x%X  Len=%zu\n\n", pdu_tag, pdu_len);

    char *enterprise = decode_oid(final, &p);
    char *agent = decode_ip(final, &p);
    int generic = decode_int(final, &p);
    int specific = decode_int(final, &p);
    int timestamp = decode_int(final, &p);

    printf("Enterprise OID: %s\n", enterprise);
    printf("Agent Address : %s\n", agent);
    printf("Generic Trap  : %d\n", generic);
    printf("Specific Trap : %d\n", specific);
    printf("Timestamp     : %d\n\n", timestamp);

    free(enterprise);
    free(agent);

    /* -------- VarBind List -------- */
    get_tag(final, &p); // SEQ
    size_t vblen = get_len(final, &p);

    printf("--- Variable Bindings ---\n");

    size_t vend = p + vblen;

    while (p < vend)
    {
        get_tag(final, &p); // SEQ
        size_t vlen = get_len(final, &p);
        size_t v_end = p + vlen;

        char *oid = decode_oid(final, &p);

        uint8_t tag = final[p];
        if (tag == 0x04)
        {
            char *str = decode_octet(final, &p);
            printf("OID %s = STRING \"%s\"\n", oid, str);
            free(str);
        }
        else if (tag == 0x02)
        {
            int iv = decode_int(final, &p);
            printf("OID %s = INTEGER %d\n", oid, iv);
        }
        else if (tag == 0x06)
        {
            char *valoid = decode_oid(final, &p);
            printf("OID %s = OID %s\n", oid, valoid);
            free(valoid);
        }

        free(oid);
        p = v_end;
    }

    return 0;
}

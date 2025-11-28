#include "snmp_asn1.h"

/* Membership lookup for SNMP SEQ types */
static uint8_t SNMP_SEQs[] = {
    ASN1_SEQ,
    SNMP_GETREQUEST,
    SNMP_GETRESPONSE,
    SNMP_GETNEXTREQUEST,
    SNMP_SETREQUEST,
    SNMP_TRAP};

static uint8_t SNMP_INTs[] = {
    ASN1_INT,
    SNMP_COUNTER,
    SNMP_GAUGE,
    SNMP_TIMETICKS};

static int in_list(uint8_t t, uint8_t *list, int n)
{
    for (int i = 0; i < n; i++)
        if (list[i] == t)
            return 1;
    return 0;
}

/* Encode ASN.1 length */
buf_t tobytes_len(size_t l)
{
    buf_t out;
    if (l < 0x80)
    {
        out.data = malloc(1);
        out.data[0] = l;
        out.len = 1;
        return out;
    }

    uint8_t tmp[8];
    int count = 0;

    while (l > 0)
    {
        tmp[count++] = l & 0xFF;
        l >>= 8;
    }

    out.data = malloc(1 + count);
    out.data[0] = 0x80 + count;

    for (int i = 0; i < count; i++)
        out.data[1 + i] = tmp[count - 1 - i];

    out.len = 1 + count;
    return out;
}

/* Encode ASN.1 tag+value */
buf_t tobytes_tv(uint8_t t, const char *v_str, int v_int)
{
    buf_t out = {0};
    buf_t lenbuf;
    uint8_t *buf = NULL;
    size_t buf_len = 0;

    /* SEQUENCE-like just stores raw buffer (string version) */
    if (in_list(t, SNMP_SEQs, sizeof(SNMP_SEQs)))
    {
        buf_len = strlen(v_str);
        buf = malloc(buf_len);
        memcpy(buf, v_str, buf_len);
    }

    /* OCTET STRING */
    else if (t == ASN1_OCTSTR)
    {
        buf_len = strlen(v_str);
        buf = malloc(buf_len);
        memcpy(buf, v_str, buf_len);
    }

    /* INTEGER types */
    else if (in_list(t, SNMP_INTs, sizeof(SNMP_INTs)))
    {
        int v = v_int;
        if (v < 0)
        {
            out.len = 0;
            return out;
        }

        uint8_t tmp[8];
        int count = 0;

        if (v == 0)
        {
            tmp[count++] = 0;
        }
        else
        {
            while (v > 0)
            {
                tmp[count++] = v & 0xFF;
                v >>= 8;
            }
        }

        /* Ensure MSB is not set (sign bit) */
        if (tmp[count - 1] & 0x80)
            tmp[count++] = 0x00;

        buf_len = count;
        buf = malloc(buf_len);
        for (int i = 0; i < count; i++)
            buf[i] = tmp[count - 1 - i];
    }

    /* NULL */
    else if (t == ASN1_NULL)
    {
        buf = NULL;
        buf_len = 0;
    }

    /* OID encoding */
    else if (t == ASN1_OID)
    {
        char *copy = strdup(v_str);
        char *tok = strtok(copy, ".");
        int oid[32];
        int n = 0;

        while (tok)
        {
            oid[n++] = atoi(tok);
            tok = strtok(NULL, ".");
        }

        uint8_t tmp[256];
        int p = 0;

        tmp[p++] = oid[0] * 40 + oid[1];

        for (int i = 2; i < n; i++)
        {
            int value = oid[i];
            uint8_t stack[8];
            int sc = 0;

            do
            {
                stack[sc++] = value & 0x7F;
                value >>= 7;
            } while (value > 0);

            for (int k = sc - 1; k >= 0; k--)
            {
                uint8_t byte = stack[k];
                if (k != 0)
                    byte |= 0x80;
                tmp[p++] = byte;
            }
        }

        buf = malloc(p);
        memcpy(buf, tmp, p);
        buf_len = p;
        free(copy);
    }

    /* IP address (dotted string) */
    else if (t == SNMP_IPADDR)
    {
        char *copy = strdup(v_str);
        char *tok = strtok(copy, ".");
        uint8_t tmp[4];
        int p = 0;

        while (tok && p < 4)
        {
            tmp[p++] = atoi(tok);
            tok = strtok(NULL, ".");
        }

        buf = malloc(p);
        memcpy(buf, tmp, p);
        buf_len = p;
        free(copy);
    }

    /* Assemble final TLV buffer */
    lenbuf = tobytes_len(buf_len);
    out.len = 1 + lenbuf.len + buf_len;
    out.data = malloc(out.len);

    out.data[0] = t;
    memcpy(out.data + 1, lenbuf.data, lenbuf.len);
    memcpy(out.data + 1 + lenbuf.len, buf, buf_len);

    free(lenbuf.data);
    free(buf);

    return out;
}

/* Decode ASN.1 length */
int frombytes_lenat(uint8_t *b, size_t ptr, size_t *length, size_t *header_len)
{
    if (b[ptr + 1] < 0x80)
    {
        *length = b[ptr + 1];
        *header_len = 1;
        return 0;
    }

    size_t count = b[ptr + 1] & 0x7F;
    size_t l = 0;

    for (size_t i = 0; i < count; i++)
        l = (l << 8) | b[ptr + 2 + i];

    *length = l;
    *header_len = 1 + count;
    return 0;
}

/* Decode tag+value */
int frombytes_tvat(uint8_t *b, size_t ptr, size_t *next_ptr, uint8_t *out_type, char **out_value)
{
    uint8_t t = b[ptr];
    size_t len, hl;

    frombytes_lenat(b, ptr, &len, &hl);

    size_t data_start = ptr + 1 + hl;
    size_t end = data_start + len;

    *out_type = t;

    /* SEQ and OCTET STRING: return raw bytes as hex */
    if (t == ASN1_OCTSTR)
    {
        char *s = malloc(len + 1);
        memcpy(s, b + data_start, len);
        s[len] = 0;
        *out_value = s;
    }

    /* INTEGER */
    else if (in_list(t, SNMP_INTs, sizeof(SNMP_INTs)))
    {
        int v = 0;
        for (size_t i = data_start; i < end; i++)
            v = (v << 8) | b[i];

        char *s = malloc(16);
        sprintf(s, "%d", v);
        *out_value = s;
    }

    /* NULL */
    else if (t == ASN1_NULL)
    {
        *out_value = strdup("NULL");
    }

    /* OID */
    else if (t == ASN1_OID)
    {
        char tmp[256];
        int pos = 0;

        uint8_t first = b[data_start];
        pos += sprintf(tmp + pos, "%d.%d", first / 40, first % 40);

        size_t p = data_start + 1;
        int value = 0;

        while (p < end)
        {
            uint8_t c = b[p++];
            if (c & 0x80)
            {
                value = (value << 7) | (c & 0x7F);
            }
            else
            {
                value = (value << 7) | c;
                pos += sprintf(tmp + pos, ".%d", value);
                value = 0;
            }
        }

        *out_value = strdup(tmp);
    }

    /* IP address */
    else if (t == SNMP_IPADDR)
    {
        char tmp[32];
        sprintf(tmp, "%d.%d.%d.%d",
                b[data_start], b[data_start + 1], b[data_start + 2], b[data_start + 3]);
        *out_value = strdup(tmp);
    }

    *next_ptr = end;
    return 0;
}

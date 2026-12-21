#include "verdict.h"
#include <stdio.h>

#define ANY 0x100  // wildcard for class/subclass/protocol

// First match wins, so specific entries go before wildcards.
static const struct {
    uint16_t cls, sub, proto;
    uint32_t flags;
} CLASS_TABLE[] = {
    {0x02, 0x02, 0xFF, PS_F_NETWORK},     // RNDIS (Windows)
    {0x02, 0x06, ANY, PS_F_NETWORK},      // ECM
    {0x02, 0x0C, ANY, PS_F_NETWORK},      // EEM
    {0x02, 0x0D, ANY, PS_F_NETWORK},      // NCM
    {0x02, 0x0E, ANY, PS_F_NETWORK},      // MBIM
    {0x02, ANY, ANY, PS_F_SERIAL},        // ACM and other CDC control
    {0x03, ANY, 0x01, PS_F_KEYBOARD},
    {0x03, ANY, 0x02, PS_F_MOUSE},
    {0x03, ANY, ANY, PS_F_HID_OTHER},
    {0x08, ANY, ANY, PS_F_STORAGE},
    {0x09, ANY, ANY, PS_F_HUB},
    {0x0A, ANY, ANY, 0},                  // CDC data, judged by its control interface
    {0xE0, 0x01, 0x03, PS_F_NETWORK},     // RNDIS (wireless controller class)
    {0xEF, 0x04, 0x01, PS_F_NETWORK},     // RNDIS (misc class)
    {0xFF, ANY, ANY, PS_F_VENDOR},
    {ANY, ANY, ANY, PS_F_OTHER},
};

// A rule fires when every `all` bit is set, at least one `any` bit is set (if any
// given), and no `none` bit is set. Order here is report order.
static const struct {
    uint32_t all, any, none;
    ps_level_t level;
    const char *text;
} RULES[] = {
    {PS_F_STORAGE, PS_F_HID, 0, PS_DANGER,
     "storage and keyboard/HID in one device: the classic BadUSB shape"},
    {PS_F_HIDDEN, 0, 0, PS_WARN, "never says it is a keyboard, but its report descriptor has keys"},
    {PS_F_KEYBOARD, 0, 0, PS_WARN, "acts as a keyboard: it can type commands"},
    {PS_F_HID_OTHER, 0, 0, PS_WARN,
     "HID without a boot protocol: it may still send keystrokes (report descriptor not checked)"},
    {PS_F_MOUSE, 0, 0, PS_WARN, "acts as a mouse: it can move the pointer and click"},
    {PS_F_MEDIA, 0, 0, PS_NOTE, "has media keys (volume, play, open an app)"},
    {PS_F_HID_KNOWN, 0, 0, PS_NOTE, "read its HID report descriptors: it has no keys to type with"},
    {PS_F_NETWORK, 0, 0, PS_WARN, "acts as a network adapter: it can try to reroute your traffic"},
    {PS_F_HUB, 0, 0, PS_WARN, "is a hub: devices behind it are not checked"},
    {PS_F_MALFORMED, 0, 0, PS_WARN, "descriptors are broken or incomplete"},
    {PS_F_SERIAL, 0, 0, PS_NOTE, "has a serial/modem port (CDC)"},
    {PS_F_VENDOR, 0, 0, PS_NOTE, "has a vendor-specific interface: purpose unknown without its driver"},
    {PS_F_OTHER, 0, 0, PS_NOTE, "has other interface classes (see list above)"},
    {PS_F_STORAGE, 0, ~(uint32_t)(PS_F_STORAGE | PS_F_DATA), PS_OK, "plain mass storage only"},
    {PS_F_DATA, 0, 0, PS_NOTE, "it enumerated, so this cable and port carry USB data, not just power"},
};

static int field_match(uint16_t want, uint8_t got) { return want == ANY || want == got; }

uint32_t ps_class_flags(uint8_t cls, uint8_t sub, uint8_t proto)
{
    for (size_t i = 0; i < sizeof CLASS_TABLE / sizeof CLASS_TABLE[0]; i++) {
        if (field_match(CLASS_TABLE[i].cls, cls) && field_match(CLASS_TABLE[i].sub, sub) &&
            field_match(CLASS_TABLE[i].proto, proto)) {
            return CLASS_TABLE[i].flags;
        }
    }
    return PS_F_OTHER;  // unreachable: last entry matches everything
}

uint32_t ps_device_flags(const uint8_t *dev, size_t len)
{
    if (len < 18 || dev[0] < 18 || dev[1] != 0x01) {
        return PS_F_DATA | PS_F_MALFORMED;
    }
    // class 0 and the IAD marker both mean "look at the interfaces"
    if (dev[4] == 0x00 || (dev[4] == 0xEF && dev[5] == 0x02 && dev[6] == 0x01)) return PS_F_DATA;
    return PS_F_DATA | ps_class_flags(dev[4], dev[5], dev[6]);
}

const uint8_t *ps_next_intf(const uint8_t *cfg, size_t len, size_t *off, int *bad)
{
    if (len < 9 || cfg[0] < 9 || cfg[1] != 0x02) {
        *bad = 1;
        return NULL;
    }
    size_t total = (size_t)cfg[2] | ((size_t)cfg[3] << 8);
    if (total > len) {
        *bad = 1;
        total = len;
    }
    if (total < cfg[0]) {
        *bad = 1;
        return NULL;
    }
    if (*off == 0) {
        *off = cfg[0];  // skip the config descriptor itself
    }
    while (*off + 2 <= total) {
        const uint8_t *d = cfg + *off;
        if (d[0] < 2 || *off + d[0] > total) {
            *bad = 1;
            return NULL;
        }
        *off += d[0];
        if (d[1] == 0x04) {
            if (d[0] < 9) {
                *bad = 1;
                return NULL;
            }
            return d;
        }
    }
    if (*off != total) *bad = 1;  // a stray byte at the end
    return NULL;
}

uint32_t ps_config_flags(const uint8_t *cfg, size_t len)
{
    uint32_t flags = 0;
    size_t off = 0;
    int bad = 0;
    const uint8_t *intf;
    while ((intf = ps_next_intf(cfg, len, &off, &bad)) != NULL) {
        flags |= ps_class_flags(intf[5], intf[6], intf[7]);
    }
    return bad ? flags | PS_F_MALFORMED : flags;
}

uint32_t ps_report_flags(const uint8_t *rd, size_t len)
{
    uint32_t flags = 0, page = 0, stack[8];
    int depth = 0, pointer = 0, xy = 0;
    size_t i = 0;
    while (i < len) {
        uint8_t head = rd[i++];
        if (head == 0xFE) {  // long item: a size, a tag, then the data
            if (i + 2 > len || i + 2 + rd[i] > len) return flags | PS_F_MALFORMED;
            i += 2 + (size_t)rd[i];
            continue;
        }
        size_t size = (head & 3) == 3 ? 4 : head & 3;
        if (i + size > len) return flags | PS_F_MALFORMED;
        uint32_t v = 0;
        for (size_t k = 0; k < size; k++) v |= (uint32_t)rd[i + k] << (8 * k);
        i += size;
        switch (head & 0xFC) {
        case 0x04: page = v; break;
        case 0xA4:  // push
            if (depth == 8) return flags | PS_F_MALFORMED;
            stack[depth++] = page;
            break;
        case 0xB4:  // pop
            if (depth == 0) return flags | PS_F_MALFORMED;
            page = stack[--depth];
            break;
        case 0x08: case 0x18: case 0x28: {  // usage, or either end of a range of them
            uint32_t p = size == 4 ? v >> 16 : page, u = v & 0xFFFF;
            if (size == 4 && p == 0x07) flags |= PS_F_KEYBOARD;  // a usage can name its own page
            if (p == 0x01 && (u == 0x01 || u == 0x02)) pointer = 1;
            if (p == 0x01 && (u == 0x30 || u == 0x31)) xy = 1;
            break;
        }
        case 0x80:  // input: the device sends this field to the computer
            if (v & 1) break;  // constant, only padding
            if (page == 0x07) flags |= PS_F_KEYBOARD;
            if (page == 0x0C) flags |= PS_F_MEDIA;
            break;
        }
    }
    return pointer && xy ? flags | PS_F_MOUSE : flags;
}

int ps_hid_count(const uint8_t *cfg, size_t len)
{
    size_t off = 0;
    int bad = 0, n = 0;
    const uint8_t *i;
    while ((i = ps_next_intf(cfg, len, &off, &bad)) != NULL) n += i[5] == 0x03;
    return n;
}

uint32_t ps_add_reports(uint32_t flags, uint32_t seen, int read, int hid)
{
    if ((seen & PS_F_KEYBOARD) && !(flags & PS_F_KEYBOARD)) flags |= PS_F_HIDDEN;
    flags |= seen;
    if (hid > 0 && read >= hid && !(seen & PS_F_MALFORMED)) {
        flags &= ~(uint32_t)PS_F_HID_OTHER;
        if (!(flags & PS_F_KEYBOARD)) flags |= PS_F_HID_KNOWN;
    }
    return flags;
}

void ps_judge(uint32_t flags, ps_verdict_t *out)
{
    out->level = PS_OK;
    out->n = 0;
    for (size_t i = 0; i < sizeof RULES / sizeof RULES[0]; i++) {
        if ((flags & RULES[i].all) != RULES[i].all) continue;
        if (RULES[i].any && !(flags & RULES[i].any)) continue;
        if (flags & RULES[i].none) continue;
        if (out->n < PS_MAX_FINDINGS) {
            out->findings[out->n++] = (ps_finding_t){RULES[i].level, RULES[i].text};
        }
        if (RULES[i].level > out->level) out->level = RULES[i].level;
    }
}

const char *ps_class_name(uint8_t cls)
{
    switch (cls) {
    case 0x01: return "audio";
    case 0x02: return "CDC control";
    case 0x03: return "HID";
    case 0x05: return "physical";
    case 0x06: return "image";
    case 0x07: return "printer";
    case 0x08: return "mass storage";
    case 0x09: return "hub";
    case 0x0A: return "CDC data";
    case 0x0B: return "smart card";
    case 0x0D: return "content security";
    case 0x0E: return "video";
    case 0x0F: return "healthcare";
    case 0x10: return "audio/video";
    case 0xDC: return "diagnostic";
    case 0xE0: return "wireless controller";
    case 0xEF: return "misc";
    case 0xFE: return "app specific";
    case 0xFF: return "vendor specific";
    default:   return "unknown";
    }
}

const char *ps_level_name(ps_level_t level)
{
    static const char *const names[] = {"OK", "NOTE", "WARNING", "DANGER"};
    return names[level];
}

void ps_string_ascii(const uint8_t *str_desc, size_t len, char *out, size_t out_len)
{
    size_t o = 0;
    if (out_len == 0) return;
    if (len >= 2 && str_desc[1] == 0x03) {
        size_t n = str_desc[0] < len ? str_desc[0] : len;
        for (size_t i = 2; i + 1 < n && o + 1 < out_len; i += 2) {
            uint16_t c = (uint16_t)(str_desc[i] | (str_desc[i + 1] << 8));
            out[o++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
        }
    }
    out[o] = '\0';
}

void ps_print_config(const uint8_t *cfg, size_t len, int n, int total)
{
    if (len < 9) {
        printf("config %d of %d: cut short (%zu bytes)\n", n, total, len);
        return;
    }
    printf("config %d of %d: value %d, %d mA%s\n", n, total, cfg[5], cfg[8] * 2,
           (cfg[7] & 0x40) ? ", self-powered" : "");
    size_t off = 0;
    int bad = 0;
    const uint8_t *i;
    while ((i = ps_next_intf(cfg, len, &off, &bad)) != NULL) {
        printf("  interface %d alt %d: class %02x (%s) sub %02x proto %02x, %d endpoints\n",
               i[2], i[3], i[5], ps_class_name(i[5]), i[6], i[7], i[4]);
    }
    if (bad) printf("  (descriptor broken or cut short)\n");
}

void ps_print_verdict(const ps_verdict_t *v)
{
    printf("verdict  %s\n", ps_level_name(v->level));
    for (int k = 0; k < v->n; k++) {
        printf("  [%s] %s\n", ps_level_name(v->findings[k].level), v->findings[k].text);
    }
    printf("This is a check, not a guarantee: a device can change behavior later.\n");
}

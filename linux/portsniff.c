// PortSniff's checks on a Linux computer. Reads the descriptors the kernel already
// saved in sysfs and sends nothing to the device.
#include <glob.h>
#include <stdio.h>
#include <string.h>
#include "verdict.h"

#define MAX_CONFIGS 8  // USB_MAXCONFIG: the kernel keeps no more than this

static size_t read_file(const char *dir, const char *name, uint8_t *buf, size_t cap)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

// The device chose these bytes, so nothing unprintable reaches the terminal.
static void print_string(const char *label, const char *dir, const char *name)
{
    uint8_t s[256];
    size_t n = read_file(dir, name, s, sizeof s);
    if (n && s[n - 1] == '\n') n--;
    if (!n) {
        printf("%-9s(none)\n", label);
        return;
    }
    printf("%-9s\"", label);
    for (size_t i = 0; i < n; i++) putchar(s[i] >= 0x20 && s[i] <= 0x7e ? s[i] : '?');
    printf("\"\n");
}

static int inspect(const char *dir)
{
    static uint8_t buf[18 + MAX_CONFIGS * 65535];
    size_t len = read_file(dir, "descriptors", buf, sizeof buf);
    if (!len) {
        fprintf(stderr, "portsniff: cannot read %s/descriptors\n", dir);
        return 1;
    }
    uint32_t flags = ps_device_flags(buf, len);
    int hid = 0;

    printf("\n==== PortSniff report ====\n%-9s%s\n", "path", dir);
    if (len >= 18) {
        printf("%-9s%02x%02x:%02x%02x  USB %x.%02x\n", "device", buf[9], buf[8], buf[11], buf[10],
               buf[3], buf[2]);
        printf("%-9sclass %02x (%s) sub %02x proto %02x\n", "devclass", buf[4],
               buf[4] ? ps_class_name(buf[4]) : "per interface", buf[5], buf[6]);
        print_string("maker", dir, "manufacturer");
        print_string("product", dir, "product");
        print_string("serial", dir, "serial");

        // sysfs holds the configurations back to back, each wTotalLength long.
        size_t off = 18;
        int ncfg = buf[17], c = 0;
        while (c < ncfg && c < MAX_CONFIGS && off + 4 <= len) {
            size_t total = (size_t)buf[off + 2] | ((size_t)buf[off + 3] << 8);
            ps_print_config(buf + off, len - off, ++c, ncfg);
            flags |= ps_config_flags(buf + off, len - off);
            hid += ps_hid_count(buf + off, len - off);
            if (total < 9) break;  // broken, already flagged; no way to find the next one
            off += total;
        }
        if (c < ncfg || ncfg == 0) {
            printf("claims %d configurations, only %d could be checked\n", ncfg, c);
            flags |= PS_F_MALFORMED;
        }
    }
    // The report descriptors the kernel fetched when it set the device up, one per HID interface in use.
    char pattern[600];
    snprintf(pattern, sizeof pattern, "%s/*:*/*:*:*.*/report_descriptor", dir);
    glob_t g;
    uint32_t seen = 0;
    int nread = 0;
    if (hid && glob(pattern, 0, NULL, &g) == 0) {
        for (size_t i = 0; i < g.gl_pathc; i++) {
            uint8_t rd[4097];  // HID_MAX_DESCRIPTOR_SIZE is 4096
            *strrchr(g.gl_pathv[i], '/') = '\0';
            size_t n = read_file(g.gl_pathv[i], "report_descriptor", rd, sizeof rd);
            if (!n) continue;
            seen |= ps_report_flags(rd, n);
            nread++;
        }
        globfree(&g);
    }
    if (hid) printf("hid      %d interface%s, %d report descriptor%s read\n", hid, hid == 1 ? "" : "s", nread, nread == 1 ? "" : "s");
    flags = ps_add_reports(flags, seen, nread, hid);

    ps_verdict_t v;
    ps_judge(flags, &v);
    ps_print_verdict(&v);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && argv[1][0] == '-') {
        printf("usage: portsniff [/sys/bus/usb/devices/DEVICE ...]\n"
               "With no argument, checks every USB device plugged in now.\n");
        return strcmp(argv[1], "-h") && strcmp(argv[1], "--help");
    }
    int err = 0;
    if (argc > 1) {
        for (int i = 1; i < argc; i++) err |= inspect(argv[i]);
        return err;
    }
    // Names start with a digit for real devices; "usb1" and so on are the computer's own root hubs.
    glob_t g;
    if (glob("/sys/bus/usb/devices/[0-9]*/descriptors", 0, NULL, &g) != 0) {
        printf("No USB devices plugged in.\n");
        return 0;
    }
    for (size_t i = 0; i < g.gl_pathc; i++) {
        *strrchr(g.gl_pathv[i], '/') = '\0';
        err |= inspect(g.gl_pathv[i]);
    }
    globfree(&g);
    return err;
}

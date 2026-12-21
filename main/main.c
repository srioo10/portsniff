// PortSniff: plug a USB device into the S3's OTG port, get a report of what it
// says it is, and a green/yellow/red verdict on the RGB LED.
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_intr_alloc.h"
#include "usb/usb_host.h"
#include "led_strip.h"
#include "verdict.h"

#define CFG_BUF_LEN 2048  // matches CONFIG_USB_HOST_CONTROL_TRANSFER_MAX_SIZE
#define MAX_CONFIGS 8

static const char *TAG = "portsniff";

static led_strip_handle_t s_led;
static usb_host_client_handle_t s_client;
static uint8_t s_new_addr;      // set by the client callback, consumed by the client task
static usb_device_handle_t s_dev;
static bool s_gone;

static void led_set(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_led) return;
    led_strip_set_pixel(s_led, 0, r, g, b);
    led_strip_refresh(s_led);
}

static void led_init(void)
{
#if CONFIG_PORTSNIFF_LED_GPIO >= 0
    led_strip_config_t strip = {
        .strip_gpio_num = CONFIG_PORTSNIFF_LED_GPIO,
        .max_leds = 1,
        .led_pixel_format = LED_PIXEL_FORMAT_GRB,
        .led_model = LED_MODEL_WS2812,
    };
    led_strip_rmt_config_t rmt = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10 * 1000 * 1000,
    };
    ESP_ERROR_CHECK(led_strip_new_rmt_device(&strip, &rmt, &s_led));
#endif
}

static void led_idle(void) { led_set(0, 0, 16); }

static void led_verdict(ps_level_t level)
{
    switch (level) {
    case PS_OK:
    case PS_NOTE:   led_set(0, 32, 0); break;
    case PS_WARN:   led_set(32, 20, 0); break;
    case PS_DANGER: led_set(48, 0, 0); break;
    }
}

static void client_event_cb(const usb_host_client_event_msg_t *msg, void *arg)
{
    if (msg->event == USB_HOST_CLIENT_EVENT_NEW_DEV) {
        s_new_addr = msg->new_dev.address;
    } else if (msg->event == USB_HOST_CLIENT_EVENT_DEV_GONE) {
        s_gone = true;
    }
}

static void ctrl_done_cb(usb_transfer_t *xfer)
{
    *(volatile bool *)xfer->context = true;
}

// Sends the request in xfer's setup packet and waits. Returns how many bytes came back, or -1.
static int fetch(usb_transfer_t *xfer)
{
    volatile bool done = false;
    xfer->num_bytes = sizeof(usb_setup_packet_t) + CFG_BUF_LEN;
    xfer->device_handle = s_dev;
    xfer->bEndpointAddress = 0;
    xfer->callback = ctrl_done_cb;
    xfer->context = (void *)&done;
    if (usb_host_transfer_submit_control(s_client, xfer) != ESP_OK) return -1;
    // shortcut: no timeout (IDF 5.3 control transfers have none); a stalled device
    // hangs here until unplugged, which completes the transfer with NO_DEVICE.
    while (!done) {
        usb_host_client_handle_events(s_client, portMAX_DELAY);
    }
    if (xfer->status != USB_TRANSFER_STATUS_COMPLETED) return -1;
    return xfer->actual_num_bytes - (int)sizeof(usb_setup_packet_t);
}

// Reads configuration descriptor `index` into xfer. Returns its length, or -1.
static int read_config(usb_transfer_t *xfer, uint8_t index)
{
    USB_SETUP_PACKET_INIT_GET_CONFIG_DESC((usb_setup_packet_t *)xfer->data_buffer, index, CFG_BUF_LEN);
    return fetch(xfer);
}

// Reads the HID report descriptor of one interface in the active configuration.
static int read_report(usb_transfer_t *xfer, uint8_t intf)
{
    usb_setup_packet_t *s = (usb_setup_packet_t *)xfer->data_buffer;
    s->bmRequestType = USB_BM_REQUEST_TYPE_DIR_IN | USB_BM_REQUEST_TYPE_TYPE_STANDARD | USB_BM_REQUEST_TYPE_RECIP_INTERFACE;
    s->bRequest = USB_B_REQUEST_GET_DESCRIPTOR;
    s->wValue = 0x2200;
    s->wIndex = intf;
    s->wLength = CFG_BUF_LEN;
    return fetch(xfer);
}

static void print_string(const char *label, const usb_str_desc_t *s)
{
    char buf[128];
    if (s) {
        ps_string_ascii((const uint8_t *)s, s->bLength, buf, sizeof buf);
        printf("%-9s\"%s\"\n", label, buf);
    } else {
        printf("%-9s(none)\n", label);
    }
}

static void inspect(uint8_t addr)
{
    if (usb_host_device_open(s_client, addr, &s_dev) != ESP_OK) {
        ESP_LOGW(TAG, "device at address %d vanished before it could be opened", addr);
        s_dev = NULL;
        return;
    }

    const usb_device_desc_t *dd;
    usb_device_info_t info;
    ESP_ERROR_CHECK(usb_host_get_device_descriptor(s_dev, &dd));
    ESP_ERROR_CHECK(usb_host_device_info(s_dev, &info));

    static const char *const speeds[] = {"low", "full", "high"};
    printf("\n==== PortSniff report ====\n");
    printf("%-9s%04x:%04x  USB %x.%02x  %s speed\n", "device", dd->idVendor, dd->idProduct,
           dd->bcdUSB >> 8, dd->bcdUSB & 0xff, info.speed < 3 ? speeds[info.speed] : "?");
    printf("%-9sclass %02x (%s) sub %02x proto %02x\n", "devclass", dd->bDeviceClass,
           dd->bDeviceClass ? ps_class_name(dd->bDeviceClass) : "per interface",
           dd->bDeviceSubClass, dd->bDeviceProtocol);
    print_string("maker", info.str_desc_manufacturer);
    print_string("product", info.str_desc_product);
    print_string("serial", info.str_desc_serial_num);

    uint32_t flags = ps_device_flags((const uint8_t *)dd, dd->bLength);

    // Read every configuration, not just the active one: a device can hide an
    // interface in a config the host never selects by default.
    int ncfg = dd->bNumConfigurations, hid = 0;
    if (ncfg > MAX_CONFIGS) {
        printf("claims %d configurations, checking the first %d\n", ncfg, MAX_CONFIGS);
        flags |= PS_F_MALFORMED;
        ncfg = MAX_CONFIGS;
    }
    usb_transfer_t *xfer;
    ESP_ERROR_CHECK(usb_host_transfer_alloc(sizeof(usb_setup_packet_t) + CFG_BUF_LEN, 0, &xfer));
    for (int c = 0; c < ncfg && !s_gone; c++) {
        int len = read_config(xfer, c);
        if (len < 0) {
            printf("config %d of %d: read failed\n", c + 1, ncfg);
            flags |= PS_F_MALFORMED;
            continue;
        }
        const uint8_t *cfg = xfer->data_buffer + sizeof(usb_setup_packet_t);
        ps_print_config(cfg, (size_t)len, c + 1, ncfg);
        flags |= ps_config_flags(cfg, len);
        hid += ps_hid_count(cfg, len);
    }
    // What each HID interface can really send. Only the active configuration answers this,
    // so HID hiding in another one stays "not checked".
    const usb_config_desc_t *active;
    if (hid && !s_gone && usb_host_get_active_config_descriptor(s_dev, &active) == ESP_OK) {
        const uint8_t *cfg = (const uint8_t *)active, *intf;
        uint32_t seen = 0;
        size_t off = 0;
        int bad = 0, nread = 0;
        while (!s_gone && (intf = ps_next_intf(cfg, active->wTotalLength, &off, &bad)) != NULL) {
            if (intf[5] != 0x03 || intf[3] != 0) continue;
            int len = read_report(xfer, intf[2]);
            if (len <= 0) continue;
            seen |= ps_report_flags(xfer->data_buffer + sizeof(usb_setup_packet_t), len);
            nread++;
        }
        printf("hid      %d interfaces, %d report descriptors read\n", hid, nread);
        flags = ps_add_reports(flags, seen, nread, hid);
    }
    usb_host_transfer_free(xfer);

    if (s_gone) {
        printf("device left before the check finished\n");
        return;
    }

    ps_verdict_t v;
    ps_judge(flags, &v);
    ps_print_verdict(&v);
    led_verdict(v.level);
}

static void client_task(void *arg)
{
    usb_host_client_config_t cfg = {
        .is_synchronous = false,
        .max_num_event_msg = 5,
        .async = {.client_event_callback = client_event_cb},
    };
    ESP_ERROR_CHECK(usb_host_client_register(&cfg, &s_client));
    printf("PortSniff ready. Plug a device into the USB-OTG port.\n");

    while (1) {
        // A device can leave and come back as something else before we get here, so clear the old one first
        // and only wait for events when nothing is left to do.
        if (s_gone && s_dev) {
            ESP_ERROR_CHECK(usb_host_device_close(s_client, s_dev));
            s_dev = NULL;
            s_gone = false;
            printf("device removed\n");
            led_idle();
        } else if (s_new_addr && !s_dev) {
            uint8_t addr = s_new_addr;
            s_new_addr = 0;
            s_gone = false;
            inspect(addr);
        } else {
            usb_host_client_handle_events(s_client, portMAX_DELAY);
        }
    }
}

void app_main(void)
{
    led_init();
    led_idle();

    usb_host_config_t host_cfg = {.intr_flags = ESP_INTR_FLAG_LEVEL1};
    ESP_ERROR_CHECK(usb_host_install(&host_cfg));
    xTaskCreatePinnedToCore(client_task, "client", 4096, NULL, 5, NULL, 0);

    // The library task: never uninstalls, PortSniff runs until power-off.
    while (1) {
        uint32_t ev;
        usb_host_lib_handle_events(portMAX_DELAY, &ev);
        if (ev & USB_HOST_LIB_EVENT_FLAGS_NO_CLIENTS) {
            usb_host_device_free_all();
        }
    }
}

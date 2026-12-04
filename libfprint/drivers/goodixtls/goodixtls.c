/*
 * Goodix TLS fingerprint driver for 27c6:55a4
 * Copyright (C) 2025
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#include "goodixtls.h"
#include "goodixtls-match.h"

#include "fpi-image.h"
#include "fpi-print.h"

#include <openssl/err.h>

#include <stdlib.h>
#include <string.h>

#define FLAG_MESSAGE   0xa0
#define FLAG_TLS       0xb0
#define FLAG_TLS_DATA  0xb2

#define CMD_NOP                    0x00
#define CMD_MCU_GET_IMAGE          0x20
#define CMD_MCU_SWITCH_TO_FDT_DOWN 0x32
#define CMD_MCU_SWITCH_TO_FDT_MODE 0x36
#define CMD_MCU_SWITCH_TO_IDLE     0x70
#define CMD_SWITCH_TO_SLEEP_MODE   0x92
#define CMD_RESET                  0xa2
#define CMD_READ_SENSOR_REGISTER   0x82
#define CMD_READ_OTP               0xa6
#define CMD_ACK                    0xb0
#define CMD_REQUEST_TLS_CONNECTION 0xd0
#define CMD_UPLOAD_CONFIG_MCU      0x90

#define USB_BUFFER_SIZE 0x10000
#define USB_CHUNK_TIMEOUT_MS 1000
#define CMD_TIMEOUT_MS 5000
#define WAIT_FINGER_TIMEOUT_MS 30000

#define IMAGE_WIDTH  GOODIX_TLS_MATCH_WIDTH
#define IMAGE_HEIGHT GOODIX_TLS_MATCH_HEIGHT
#define IMAGE_PIXELS GOODIX_TLS_MATCH_PIXELS

#define RAW12_CLIP 4095
#define ENROLL_MAX_CLIPPED_FRACTION 0.10
#define VERIFY_CAPTURE_ATTEMPTS 10
#define VERIFY_NEAR_MATCH_MIN 10
#define VERIFY_NEAR_MATCH_COUNT 2

/* The MCU FDT-down reply does not reliably block until a real touch on this
 * firmware. Poll frames against the calibration background instead. */
#define FINGER_DETECT_MAX_ATTEMPTS 100
#define FINGER_DETECT_POLL_DELAY_MS 100
#define FINGER_DETECT_DIFF_THRESHOLD 100.0
#define FINGER_RELEASE_MAX_ATTEMPTS 100
#define FINGER_RELEASE_POLL_DELAY_MS 100

#define PSK_LEN 32

G_DEFINE_TYPE (FpiDeviceGoodixTls, fpi_device_goodixtls, FP_TYPE_DEVICE)

static const guint8 goodix_psk[PSK_LEN] = { 0 };

static const guint8 fdt_mode[] = {
  0x0d, 0x01, 0x80, 0x12, 0x80, 0x12, 0x80, 0x98,
  0x80, 0x82, 0x80, 0x12, 0x80, 0xa0, 0x80, 0x99,
  0x80, 0x7f, 0x80, 0x12, 0x80, 0x9f, 0x80, 0x93,
  0x80, 0x7e
};

static const guint8 fdt_down[] = {
  0x0c, 0x01, 0x80, 0xb0, 0x80, 0xc4, 0x80, 0xba,
  0x80, 0xa6, 0x80, 0xb7, 0x80, 0xc7, 0x80, 0xc0,
  0x80, 0xaa, 0x80, 0xb4, 0x80, 0xc4, 0x80, 0xba,
  0x80, 0xa6
};

static const guint8 device_config[] = {
  0x60, 0x11, 0x60, 0x71, 0x24, 0x95, 0x2c, 0xc1,
  0x14, 0xd5, 0x10, 0xe5, 0x00, 0xe5, 0x14, 0xf9,
  0x03, 0x04, 0x02, 0x00, 0x00, 0x08, 0x00, 0x11,
  0x11, 0xba, 0x00, 0x01, 0x80, 0xca, 0x00, 0x07,
  0x00, 0x84, 0x00, 0xc0, 0xb3, 0x86, 0x00, 0xbb,
  0xc4, 0x88, 0x00, 0xba, 0xba, 0x8a, 0x00, 0xb2,
  0xb2, 0x8c, 0x00, 0xaa, 0xaa, 0x8e, 0x00, 0xc1,
  0xc1, 0x90, 0x00, 0xbb, 0xbb, 0x92, 0x00, 0xb1,
  0xb1, 0x94, 0x00, 0x00, 0xa8, 0x96, 0x00, 0x00,
  0xb6, 0x98, 0x00, 0x00, 0xbf, 0x9a, 0x00, 0x00,
  0xba, 0x50, 0x00, 0x01, 0x05, 0xd0, 0x00, 0x00,
  0x00, 0x70, 0x00, 0x00, 0x00, 0x72, 0x00, 0x78,
  0x56, 0x74, 0x00, 0x34, 0x12, 0x26, 0x00, 0x00,
  0x12, 0x20, 0x00, 0x10, 0x40, 0x12, 0x00, 0x03,
  0x04, 0x2a, 0x01, 0x02, 0x00, 0x22, 0x00, 0x01,
  0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x01,
  0x00, 0x5c, 0x00, 0x80, 0x00, 0x56, 0x00, 0x08,
  0x20, 0x58, 0x00, 0x01, 0x00, 0x32, 0x00, 0x2c,
  0x02, 0x82, 0x00, 0x80, 0x0c, 0xba, 0x00, 0x01,
  0x80, 0xca, 0x00, 0x07, 0x00, 0x2a, 0x01, 0x82,
  0x03, 0x20, 0x00, 0x10, 0x40, 0x22, 0x00, 0x01,
  0x20, 0x24, 0x00, 0x14, 0x00, 0x80, 0x00, 0x05,
  0x00, 0x5c, 0x00, 0x00, 0x01, 0x56, 0x00, 0x08,
  0x20, 0x58, 0x00, 0x03, 0x00, 0x82, 0x00, 0x80,
  0x14, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x80,
  0x00, 0x62, 0x00, 0x09, 0x03, 0x64, 0x00, 0x18,
  0x00, 0x22, 0x00, 0x00, 0x20, 0x2a, 0x01, 0x08,
  0x00, 0x5c, 0x00, 0x00, 0x01, 0x52, 0x00, 0x08,
  0x00, 0x54, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x9a, 0x69
};

static const FpIdEntry driver_ids[] = {
  { .vid = 0x27c6, .pid = 0x55a4 },
  { .virtual_envvar = NULL }
};

static GError *
tls_error (const char *message)
{
  g_autofree gchar *detail = NULL;
  unsigned long error = ERR_get_error ();

  if (error != 0)
    {
      gchar buf[256];

      ERR_error_string_n (error, buf, sizeof (buf));
      detail = g_strdup (buf);
      return g_error_new (FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                          "%s: %s", message, detail);
    }

  return g_error_new_literal (FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO, message);
}

static GBytes *
encode_inner (guint8 cmd, const guint8 *payload, gsize payload_len,
              gboolean fixed_checksum)
{
  guint8 *body;
  guint sum = 0;
  gsize i;

  body = g_malloc (4 + payload_len);
  body[0] = cmd;
  body[1] = (payload_len + 1) & 0xff;
  body[2] = (payload_len + 1) >> 8;

  if (payload_len > 0)
    memcpy (body + 3, payload, payload_len);

  for (i = 0; i < 3 + payload_len; i++)
    sum += body[i];

  body[3 + payload_len] = fixed_checksum ? 0x88 : ((0xaa - sum) & 0xff);

  return g_bytes_new_take (body, 4 + payload_len);
}

static GBytes *
decode_inner (GBytes *frame, guint8 expected_cmd, GError **error)
{
  const guint8 *data;
  gsize frame_len;
  guint inner_len;
  guint sum = 0;
  guint i;

  data = g_bytes_get_data (frame, &frame_len);
  if (frame_len < 4)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Inner message is too short");
      return NULL;
    }

  inner_len = data[1] | (data[2] << 8);
  if (inner_len < 1 || frame_len < inner_len + 3)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Invalid inner message length");
      return NULL;
    }

  for (i = 0; i < 2 + inner_len; i++)
    sum += data[i];

  if (data[2 + inner_len] != ((0xaa - sum) & 0xff))
    {
      g_autoptr(GString) hex = g_string_new (NULL);

      for (i = 0; i < frame_len; i++)
        g_string_append_printf (hex, "%02x ", data[i]);

      fp_dbg ("bad inner checksum: len=%u got=0x%02x expected=0x%02x frame=%s",
              inner_len, data[2 + inner_len], (0xaa - sum) & 0xff, hex->str);
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Invalid inner message checksum");
      return NULL;
    }

  if (data[0] != expected_cmd)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "Expected inner command 0x%02x, got 0x%02x",
                   expected_cmd, data[0]);
      return NULL;
    }

  return g_bytes_new (data + 3, inner_len - 1);
}

static GBytes *
outer_payload (GBytes *frame, GError **error)
{
  const guint8 *data;
  gsize len;

  data = g_bytes_get_data (frame, &len);
  if (len < 4)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Outer message is too short");
      return NULL;
    }

  return g_bytes_new (data + 4, len - 4);
}

static gboolean
check_ack (GBytes *frame, guint8 cmd, GError **error)
{
  g_autoptr(GBytes) payload = NULL;
  g_autoptr(GBytes) inner = NULL;
  const guint8 *data;
  gsize len;

  inner = outer_payload (frame, error);
  if (inner == NULL)
    return FALSE;

  payload = decode_inner (inner, CMD_ACK, error);
  if (payload == NULL)
    return FALSE;

  data = g_bytes_get_data (payload, &len);
  if (len < 2)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Invalid ACK length");
      return FALSE;
    }

  if ((data[1] & 0x01) == 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Device returned a NACK");
      return FALSE;
    }

  if (data[0] != cmd)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "Expected ACK for 0x%02x, got 0x%02x", cmd, data[0]);
      return FALSE;
    }

  return TRUE;
}

static gboolean
write_frame (FpiDeviceGoodixTls *self, guint8 flag, GBytes *payload,
             GCancellable *cancellable, GError **error)
{
  const guint8 *data;
  gsize payload_len;
  gsize frame_len;
  gsize padded_len;
  guint8 *buf;
  gsize offset;

  data = g_bytes_get_data (payload, &payload_len);
  frame_len = 4 + payload_len;
  padded_len = (frame_len + 63) & ~(gsize) 63;
  buf = g_malloc0 (padded_len);

  buf[0] = flag;
  buf[1] = payload_len & 0xff;
  buf[2] = payload_len >> 8;
  buf[3] = (flag + buf[1] + buf[2]) & 0xff;
  memcpy (buf + 4, data, payload_len);

  for (offset = 0; offset < padded_len; offset += 64)
    {
      gsize transferred = 0;
      g_autoptr(GError) local_error = NULL;

      if (!g_usb_device_bulk_transfer (self->usb_dev, self->ep_out,
                                       buf + offset, 64, &transferred,
                                       CMD_TIMEOUT_MS, cancellable,
                                       &local_error))
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          g_free (buf);
          return FALSE;
        }

      if (transferred != 64)
        {
          g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                               "Short USB write");
          g_free (buf);
          return FALSE;
        }
    }

  g_free (buf);
  return TRUE;
}

static gboolean
usb_read_chunk (FpiDeviceGoodixTls *self, guint timeout_ms,
                GCancellable *cancellable, GError **error)
{
  guint8 buf[USB_BUFFER_SIZE];
  gsize transferred = 0;
  g_autoptr(GError) local_error = NULL;

  if (!g_usb_device_bulk_transfer (self->usb_dev, self->ep_in,
                                   buf, sizeof (buf), &transferred,
                                   timeout_ms, cancellable, &local_error))
    {
      if (g_error_matches (local_error, G_USB_DEVICE_ERROR,
                           G_USB_DEVICE_ERROR_TIMED_OUT))
        return TRUE;

      g_propagate_error (error, g_steal_pointer (&local_error));
      return FALSE;
    }

  if (transferred > 0)
    g_byte_array_append (self->rx, buf, transferred);

  return TRUE;
}

static GBytes *
pop_frame (FpiDeviceGoodixTls *self, guint8 expected_flag)
{
  GByteArray *rx = self->rx;

  while (rx->len >= 4)
    {
      const guint8 *header = rx->data;
      guint payload_len = header[1] | (header[2] << 8);
      guint frame_len;
      GBytes *frame;

      if ((((guint) header[0] + header[1] + header[2]) & 0xff) != header[3])
        {
          fp_dbg ("discarding invalid frame header byte 0x%02x", header[0]);
          g_byte_array_remove_index (rx, 0);
          continue;
        }

      frame_len = 4 + payload_len;
      if (rx->len < frame_len)
        return NULL;

      if (header[0] != expected_flag)
        {
          fp_dbg ("skipping frame with flag 0x%02x", header[0]);
          g_byte_array_remove_range (rx, 0, frame_len);
          continue;
        }

      frame = g_bytes_new (header, frame_len);
      g_byte_array_remove_range (rx, 0, frame_len);
      return frame;
    }

  return NULL;
}

static GBytes *
read_frame (FpiDeviceGoodixTls *self, guint8 expected_flag, guint timeout_ms,
            GCancellable *cancellable, gboolean *timed_out, GError **error)
{
  gint64 deadline = 0;

  if (timeout_ms > 0)
    deadline = g_get_monotonic_time () + (gint64) timeout_ms * 1000;

  while (TRUE)
    {
      GBytes *frame = pop_frame (self, expected_flag);
      guint chunk_timeout = USB_CHUNK_TIMEOUT_MS;

      if (frame != NULL)
        return frame;

      if (deadline != 0)
        {
          gint64 remaining = (deadline - g_get_monotonic_time ()) / 1000;

          if (remaining <= 0)
            {
              if (timed_out != NULL)
                *timed_out = TRUE;
              g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Timed out waiting for frame flag 0x%02x",
                           expected_flag);
              return NULL;
            }

          chunk_timeout = MIN ((gint64) remaining, (gint64) USB_CHUNK_TIMEOUT_MS);
        }

      if (!usb_read_chunk (self, chunk_timeout, cancellable, error))
        return NULL;
    }
}

static void
drain_usb (FpiDeviceGoodixTls *self)
{
  guint8 buf[USB_BUFFER_SIZE];

  while (TRUE)
    {
      gsize transferred = 0;
      g_autoptr(GError) error = NULL;

      if (!g_usb_device_bulk_transfer (self->usb_dev, self->ep_in,
                                       buf, sizeof (buf), &transferred,
                                       50, NULL, &error))
        {
          g_clear_error (&error);
          return;
        }

      if (transferred == 0)
        return;
    }
}

static gboolean
goodix_command (FpiDeviceGoodixTls *self, guint8 cmd,
                const guint8 *payload, gsize payload_len,
                guint8 reply_flag, guint reply_timeout_ms,
                GCancellable *cancellable, GBytes **reply, GError **error)
{
  g_autoptr(GBytes) inner = NULL;
  g_autoptr(GBytes) ack = NULL;

  inner = encode_inner (cmd, payload, payload_len, FALSE);
  if (!write_frame (self, FLAG_MESSAGE, inner, cancellable, error))
    return FALSE;

  ack = read_frame (self, FLAG_MESSAGE, CMD_TIMEOUT_MS, cancellable,
                    NULL, error);
  if (ack == NULL)
    {
      g_prefix_error (error, "Failed to read ACK for 0x%02x: ", cmd);
      return FALSE;
    }

  if (!check_ack (ack, cmd, error))
    {
      g_prefix_error (error, "ACK for command 0x%02x: ", cmd);
      return FALSE;
    }

  if (reply_flag == 0)
    return TRUE;

  {
    g_autoptr(GBytes) frame = read_frame (self, reply_flag, reply_timeout_ms,
                                          cancellable, NULL, error);

    if (frame == NULL)
      {
        g_prefix_error (error, "Failed to read reply for 0x%02x: ", cmd);
        return FALSE;
      }

    if (reply_flag == FLAG_MESSAGE)
      {
        g_autoptr(GBytes) decoded = NULL;
        g_autoptr(GBytes) inner = outer_payload (frame, error);

        if (inner == NULL)
          return FALSE;

        decoded = decode_inner (inner, cmd, error);
        if (decoded == NULL)
          {
            g_prefix_error (error, "Reply for command 0x%02x: ", cmd);
            return FALSE;
          }
        *reply = g_steal_pointer (&decoded);
        return TRUE;
      }

    {
      g_autoptr(GBytes) payload = outer_payload (frame, error);

      if (payload == NULL)
        return FALSE;
      *reply = g_steal_pointer (&payload);
    }
  }

  return TRUE;
}

static gboolean
goodix_nop (FpiDeviceGoodixTls *self, GCancellable *cancellable,
            GError **error)
{
  const guint8 payload[] = { 0x00, 0x00, 0x00, 0x00 };
  g_autoptr(GBytes) inner = encode_inner (CMD_NOP, payload,
                                          sizeof (payload), TRUE);
  g_autoptr(GError) local_error = NULL;
  gboolean timed_out = FALSE;
  g_autoptr(GBytes) ack = NULL;

  if (!write_frame (self, FLAG_MESSAGE, inner, cancellable, error))
    return FALSE;

  ack = read_frame (self, FLAG_MESSAGE, 100, cancellable, &timed_out,
                    &local_error);
  if (ack == NULL)
    {
      if (timed_out)
        return TRUE;

      g_propagate_prefixed_error (error, g_steal_pointer (&local_error),
                                  "Failed to read ACK for NOP: ");
      return FALSE;
    }

  if (!check_ack (ack, CMD_NOP, error))
    {
      g_prefix_error (error, "ACK for NOP: ");
      return FALSE;
    }

  return TRUE;
}

static gboolean
goodix_reset (FpiDeviceGoodixTls *self, GCancellable *cancellable,
              GError **error)
{
  const guint8 payload[] = { 0x05, 0x14 };
  g_autoptr(GBytes) reply = NULL;
  const guint8 *data;
  gsize len;

  if (!goodix_command (self, CMD_RESET, payload, sizeof (payload),
                       FLAG_MESSAGE, CMD_TIMEOUT_MS,
                       cancellable, &reply, error))
    return FALSE;

  data = g_bytes_get_data (reply, &len);
  if (len < 1 || data[0] != 0x01)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Sensor rejected the reset");
      return FALSE;
    }

  return TRUE;
}

static gboolean
goodix_read_register (FpiDeviceGoodixTls *self, guint16 address,
                      guint8 length, GCancellable *cancellable,
                      GError **error)
{
  guint8 payload[4];
  g_autoptr(GBytes) reply = NULL;

  payload[0] = 0x00;
  payload[1] = address & 0xff;
  payload[2] = address >> 8;
  payload[3] = length;

  return goodix_command (self, CMD_READ_SENSOR_REGISTER,
                         payload, sizeof (payload),
                         FLAG_MESSAGE, CMD_TIMEOUT_MS,
                         cancellable, &reply, error);
}

static gboolean
goodix_read_otp (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                 GError **error)
{
  const guint8 payload[] = { 0x00, 0x00 };
  g_autoptr(GBytes) reply = NULL;

  return goodix_command (self, CMD_READ_OTP, payload, sizeof (payload),
                         FLAG_MESSAGE, CMD_TIMEOUT_MS,
                         cancellable, &reply, error);
}

static gboolean
goodix_upload_config (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                      GError **error)
{
  g_autoptr(GBytes) reply = NULL;
  const guint8 *data;
  gsize len;

  if (!goodix_command (self, CMD_UPLOAD_CONFIG_MCU,
                       device_config, sizeof (device_config),
                       FLAG_MESSAGE, CMD_TIMEOUT_MS,
                       cancellable, &reply, error))
    return FALSE;

  data = g_bytes_get_data (reply, &len);
  if (len < 1 || data[0] != 0x01)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Device rejected the MCU configuration");
      return FALSE;
    }

  return TRUE;
}

static gboolean
goodix_fdt_mode (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                 GError **error)
{
  g_autoptr(GBytes) reply = NULL;

  return goodix_command (self, CMD_MCU_SWITCH_TO_FDT_MODE,
                         fdt_mode, sizeof (fdt_mode),
                         FLAG_MESSAGE, CMD_TIMEOUT_MS,
                         cancellable, &reply, error);
}

static gboolean
goodix_fdt_down (FpiDeviceGoodixTls *self, gboolean wait_for_finger,
                 GCancellable *cancellable, GError **error)
{
  g_autoptr(GBytes) reply = NULL;

  return goodix_command (self, CMD_MCU_SWITCH_TO_FDT_DOWN,
                         fdt_down, sizeof (fdt_down),
                         FLAG_MESSAGE,
                         wait_for_finger ? WAIT_FINGER_TIMEOUT_MS : CMD_TIMEOUT_MS,
                         cancellable, &reply, error);
}

static gboolean
goodix_idle_mode (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                  GError **error)
{
  const guint8 payload[] = { 20, 0x00 };

  return goodix_command (self, CMD_MCU_SWITCH_TO_IDLE,
                         payload, sizeof (payload),
                         0, 0, cancellable, NULL, error);
}

static gboolean
goodix_sleep_mode (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                   GError **error)
{
  const guint8 payload[] = { 0x6c };
  g_autoptr(GBytes) reply = NULL;
  const guint8 *data;
  gsize len;

  if (!goodix_command (self, CMD_SWITCH_TO_SLEEP_MODE,
                       payload, sizeof (payload),
                       FLAG_MESSAGE, CMD_TIMEOUT_MS,
                       cancellable, &reply, error))
    return FALSE;

  data = g_bytes_get_data (reply, &len);
  if (len < 1 || data[0] != 0x01)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Failed to switch the sensor to sleep mode");
      return FALSE;
    }

  return TRUE;
}

static void
goodix_tls_free (FpiDeviceGoodixTls *self)
{
  if (self->ssl != NULL)
    {
      SSL_free (self->ssl);
      self->ssl = NULL;
    }
  else
    {
      BIO_free (self->ssl_in);
      BIO_free (self->ssl_out);
    }

  self->ssl_in = NULL;
  self->ssl_out = NULL;
  g_clear_pointer (&self->ssl_ctx, SSL_CTX_free);
}

static unsigned int
psk_server_callback (SSL *ssl, const char *identity,
                     unsigned char *psk, unsigned int max_psk_len)
{
  (void) ssl;
  (void) identity;

  if (max_psk_len < PSK_LEN)
    return 0;

  memcpy (psk, goodix_psk, PSK_LEN);
  return PSK_LEN;
}

static gboolean
goodix_tls_init (FpiDeviceGoodixTls *self, GError **error)
{
  self->ssl_ctx = SSL_CTX_new (TLS_server_method ());
  if (self->ssl_ctx == NULL)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                   "Failed to create TLS context");
      return FALSE;
    }

  SSL_CTX_set_max_proto_version (self->ssl_ctx, TLS1_2_VERSION);
  if (SSL_CTX_set_cipher_list (self->ssl_ctx, "PSK") != 1)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                   "Failed to configure TLS PSK ciphers");
      goto fail;
    }

  SSL_CTX_set_psk_server_callback (self->ssl_ctx, psk_server_callback);

  self->ssl_in = BIO_new (BIO_s_mem ());
  self->ssl_out = BIO_new (BIO_s_mem ());
  if (self->ssl_in == NULL || self->ssl_out == NULL)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                           "Failed to allocate TLS buffers");
      goto fail;
    }

  self->ssl = SSL_new (self->ssl_ctx);
  if (self->ssl == NULL)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                   "Failed to create TLS object");
      goto fail;
    }

  SSL_set_bio (self->ssl, self->ssl_in, self->ssl_out);
  SSL_set_accept_state (self->ssl);

  return TRUE;

fail:
  goodix_tls_free (self);
  return FALSE;
}

static gboolean
goodix_tls_feed (FpiDeviceGoodixTls *self, GBytes *record, GError **error)
{
  const guint8 *data;
  gsize len;

  data = g_bytes_get_data (record, &len);
  if (len == 0)
    return TRUE;

  {
    g_autoptr(GString) hex = g_string_new (NULL);
    gsize i;

    for (i = 0; i < len && i < 24; i++)
      g_string_append_printf (hex, "%02x ", data[i]);
    fp_dbg ("feeding TLS record len=%zu first=%s", len, hex->str);
  }

  if (BIO_write (self->ssl_in, data, len) != (int) len)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Failed to feed TLS input");
      return FALSE;
    }

  return TRUE;
}

static gboolean
goodix_tls_flush (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                  GError **error)
{
  while (BIO_ctrl_pending (self->ssl_out) > 0)
    {
      guint8 buf[4096];
      int len = BIO_read (self->ssl_out, buf, sizeof (buf));
      g_autoptr(GBytes) record = NULL;

      if (len <= 0)
        return TRUE;

      {
        g_autoptr(GString) hex = g_string_new (NULL);
        int i;

        for (i = 0; i < len && i < 24; i++)
          g_string_append_printf (hex, "%02x ", buf[i]);
        fp_dbg ("sending TLS record len=%d first=%s", len, hex->str);
      }

      record = g_bytes_new (buf, len);
      if (!write_frame (self, FLAG_TLS, record, cancellable, error))
        return FALSE;
    }

  return TRUE;
}

static gboolean
goodix_tls_handshake_step (FpiDeviceGoodixTls *self, GError **error)
{
  int ret;

  ERR_clear_error ();
  ret = SSL_do_handshake (self->ssl);
  if (ret > 0 || SSL_is_init_finished (self->ssl))
    return TRUE;

  switch (SSL_get_error (self->ssl, ret))
    {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
      return TRUE;
    default:
      {
        g_autoptr(GError) local_error = tls_error ("TLS handshake failed");

        g_propagate_error (error, g_steal_pointer (&local_error));
        return FALSE;
      }
    }
}

static gboolean
goodix_tls_connect (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                    GError **error)
{
  const guint8 payload[] = { 0x00, 0x00 };
  g_autoptr(GBytes) record = NULL;
  guint i;

  if (!goodix_command (self, CMD_REQUEST_TLS_CONNECTION,
                       payload, sizeof (payload),
                       FLAG_TLS, CMD_TIMEOUT_MS,
                       cancellable, &record, error))
    return FALSE;

  if (!goodix_tls_feed (self, record, error))
    return FALSE;
  if (!goodix_tls_handshake_step (self, error))
    return FALSE;
  if (!goodix_tls_flush (self, cancellable, error))
    return FALSE;

  for (i = 0; i < 8 && !SSL_is_init_finished (self->ssl); i++)
    {
      g_autoptr(GBytes) payload = NULL;

      g_clear_pointer (&record, g_bytes_unref);

      record = read_frame (self, FLAG_TLS, CMD_TIMEOUT_MS, cancellable,
                           NULL, error);
      if (record == NULL)
        {
          g_prefix_error (error, "Failed to read TLS handshake record: ");
          return FALSE;
        }

      payload = outer_payload (record, error);
      if (payload == NULL)
        return FALSE;

      if (!goodix_tls_feed (self, payload, error))
        return FALSE;
      if (!goodix_tls_handshake_step (self, error))
        return FALSE;
      if (!goodix_tls_flush (self, cancellable, error))
        return FALSE;
    }

  if (!SSL_is_init_finished (self->ssl))
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "TLS handshake did not complete");
      return FALSE;
    }

  g_usleep (10000);
  return TRUE;
}

static gboolean
goodix_tls_read_plaintext (FpiDeviceGoodixTls *self, GBytes *record,
                           GByteArray *plaintext, GError **error)
{
  guint8 buf[4096];

  if (!goodix_tls_feed (self, record, error))
    return FALSE;

  while (TRUE)
    {
      int len;

      ERR_clear_error ();
      len = SSL_read (self->ssl, buf, sizeof (buf));
      if (len > 0)
        {
          g_byte_array_append (plaintext, buf, len);
          continue;
        }

      switch (SSL_get_error (self->ssl, len))
        {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_ZERO_RETURN:
          return TRUE;
        default:
          {
            g_autoptr(GError) local_error = tls_error ("TLS decrypt failed");

            g_propagate_error (error, g_steal_pointer (&local_error));
            return FALSE;
          }
        }
    }
}

static int
compare_double (const void *a, const void *b)
{
  gdouble left = *(const gdouble *) a;
  gdouble right = *(const gdouble *) b;

  return (left > right) - (left < right);
}

static guint16 *
decode_raw12 (GBytes *plaintext, GError **error)
{
  const guint8 *data;
  gsize len;
  guint16 *image;
  gsize i;

  data = g_bytes_get_data (plaintext, &len);
  if (len / 6 * 4 < IMAGE_PIXELS)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "Image is too small: %" G_GSIZE_FORMAT " bytes", len);
      return NULL;
    }

  image = g_new0 (guint16, IMAGE_PIXELS);

  for (i = 0; i < IMAGE_PIXELS / 4; i++)
    {
      const guint8 *group = data + i * 6;
      guint16 *dst = image + i * 4;

      dst[0] = ((group[0] & 0x0f) << 8) | group[1];
      dst[1] = ((guint16) group[3] << 4) | (group[0] >> 4);
      dst[2] = ((group[5] & 0x0f) << 8) | group[2];
      dst[3] = ((guint16) group[4] << 4) | (group[5] >> 4);
    }

  return image;
}

static FpImage *
raw12_to_image (FpiDeviceGoodixTls *self, const guint16 *raw12)
{
  gdouble *corrected = g_new (gdouble, IMAGE_PIXELS);
  gdouble *sample = g_new (gdouble,
                           (IMAGE_WIDTH - 2) * (IMAGE_HEIGHT - 2));
  guint8 *pixels = g_malloc (IMAGE_PIXELS);
  gint sample_count = 0;
  gint clipped = 0;
  gdouble corr_min = G_MAXDOUBLE;
  gdouble corr_max = -G_MAXDOUBLE;
  gdouble white;
  gdouble range;
  gint i;

  for (i = 0; i < IMAGE_PIXELS; i++)
    {
      corrected[i] = raw12[i] -
                     (self->calib_image != NULL ?
                      (gdouble) self->calib_image[i] : 0.0);
      if (raw12[i] >= RAW12_CLIP)
        clipped++;
    }

  self->last_clipped_fraction = (gdouble) clipped / IMAGE_PIXELS;

  for (i = IMAGE_WIDTH; i < IMAGE_PIXELS - IMAGE_WIDTH; i++)
    {
      gint col = i % IMAGE_WIDTH;

      if (col == 0 || col == IMAGE_WIDTH - 1)
        continue;
      if (raw12[i] < RAW12_CLIP)
        sample[sample_count++] = corrected[i];
    }

  if (sample_count == 0)
    {
      memset (pixels, 0xff, IMAGE_PIXELS);
      g_free (corrected);
      g_free (sample);
      goto done;
    }

  qsort (sample, sample_count, sizeof (gdouble), compare_double);
  corr_min = sample[(gint) (0.03 * (sample_count - 1))];
  corr_max = sample[(gint) (0.97 * (sample_count - 1))];
  white = sample[(gint) (0.99 * (sample_count - 1))];

  for (i = 0; i < IMAGE_PIXELS; i++)
    if (raw12[i] >= RAW12_CLIP)
      corrected[i] = white;

  range = corr_max - corr_min;
  if (range < 1.0)
    range = 1.0;

  for (i = 0; i < IMAGE_PIXELS; i++)
    pixels[i] = (guint8) CLAMP ((gint) (((corrected[i] - corr_min) * 255.0) / range),
                                0, 255);

  fp_dbg ("Raw12 preprocessing: clipped=%.1f%% p3=%.0f p97=%.0f",
          self->last_clipped_fraction * 100.0, corr_min, corr_max);

  g_free (corrected);
  g_free (sample);

done:
  {
    FpImage *image = fp_image_new (IMAGE_WIDTH, IMAGE_HEIGHT);

    image->data = pixels;
    image->ppmm = 500.0 / 25.4;

    return image;
  }
}

static gboolean
goodix_get_raw12 (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                  guint16 **raw12, GError **error)
{
  const guint8 payload[] = { 0x01, 0x00 };
  g_autoptr(GBytes) record = NULL;
  g_autoptr(GBytes) cipher = NULL;
  g_autoptr(GBytes) plaintext = NULL;
  g_autoptr(GByteArray) buf = g_byte_array_new ();
  const guint8 *data;
  gsize len;

  *raw12 = NULL;

  if (!goodix_command (self, CMD_MCU_GET_IMAGE,
                       payload, sizeof (payload),
                       FLAG_TLS_DATA, CMD_TIMEOUT_MS,
                       cancellable, &record, error))
    return FALSE;

  data = g_bytes_get_data (record, &len);
  if (len <= 9)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Invalid encrypted image record");
      return FALSE;
    }

  cipher = g_bytes_new (data + 9, len - 9);
  if (!goodix_tls_read_plaintext (self, cipher, buf, error))
    return FALSE;

  plaintext = g_bytes_new (buf->data, buf->len);
  *raw12 = decode_raw12 (plaintext, error);

  return *raw12 != NULL;
}

static gboolean
goodix_get_image (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                  FpImage **image, GError **error)
{
  g_autofree guint16 *raw12 = NULL;

  if (!goodix_get_raw12 (self, cancellable, &raw12, error))
    return FALSE;

  *image = raw12_to_image (self, raw12);
  return TRUE;
}

static gboolean
goodix_calibrate (FpiDeviceGoodixTls *self, GCancellable *cancellable,
                  GError **error)
{
  guint16 *calib = NULL;

  if (!goodix_fdt_mode (self, cancellable, error))
    return FALSE;
  if (!goodix_idle_mode (self, cancellable, error))
    return FALSE;
  if (!goodix_read_register (self, 0x0082, 2, cancellable, error))
    return FALSE;

  if (!goodix_get_raw12 (self, cancellable, &calib, error))
    return FALSE;

  g_clear_pointer (&self->calib_image, g_free);
  self->calib_image = calib;

  return TRUE;
}

static gdouble
frame_diff_score (const guint16 *frame, const guint16 *background)
{
  guint64 sum = 0;
  guint i;

  for (i = 0; i < IMAGE_PIXELS; i++)
    sum += ABS ((gint) frame[i] - (gint) background[i]);

  return (gdouble) sum / IMAGE_PIXELS;
}

/* Wait for an actual finger touch or release using host-side frame diffs.
 * This prevents duplicate enroll samples when the MCU reports a touch while
 * the previous finger is still on the sensor. */
static gboolean
wait_for_finger_state (FpDevice *device, gboolean press,
                       guint16 **raw12, GError **error)
{
  FpiDeviceGoodixTls *self = FPI_GOODIX_TLS (device);
  GCancellable *cancellable = fpi_device_get_cancellable (device);
  guint max_attempts = press ? FINGER_DETECT_MAX_ATTEMPTS :
                               FINGER_RELEASE_MAX_ATTEMPTS;
  guint delay_ms = press ? FINGER_DETECT_POLL_DELAY_MS :
                           FINGER_RELEASE_POLL_DELAY_MS;
  guint i;

  if (raw12 != NULL)
    *raw12 = NULL;

  if (!press)
    fpi_device_report_finger_status_changes (device,
                                             FP_FINGER_STATUS_NEEDED,
                                             FP_FINGER_STATUS_PRESENT);

  for (i = 0; i < max_attempts; i++)
    {
      g_autofree guint16 *candidate = NULL;
      gdouble diff;

      if (g_cancellable_set_error_if_cancelled (cancellable, error))
        return FALSE;

      if (!goodix_get_raw12 (self, cancellable, &candidate, error))
        return FALSE;

      if (self->calib_image == NULL)
        {
          if (raw12 != NULL)
            *raw12 = g_steal_pointer (&candidate);
          return TRUE;
        }

      diff = frame_diff_score (candidate, self->calib_image);
      if ((press && diff >= FINGER_DETECT_DIFF_THRESHOLD) ||
          (!press && diff < FINGER_DETECT_DIFF_THRESHOLD))
        {
          fp_dbg ("Finger %s detected: diff=%.1f after %u polls",
                  press ? "press" : "release", diff, i + 1);
          if (raw12 != NULL)
            *raw12 = g_steal_pointer (&candidate);
          return TRUE;
        }

      g_usleep (delay_ms * 1000);
    }

  if (press)
    g_set_error_literal (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_GENERAL,
                         "No finger detected on the sensor");
  else
    g_set_error_literal (error, FP_DEVICE_RETRY,
                         FP_DEVICE_RETRY_REMOVE_FINGER,
                         "Please remove your finger from the sensor");
  return FALSE;
}

static gboolean
goodix_capture_image (FpDevice *device, gboolean wait_for_finger,
                      FpImage **image, GError **error)
{
  FpiDeviceGoodixTls *self = FPI_GOODIX_TLS (device);
  GCancellable *cancellable = fpi_device_get_cancellable (device);

  if (!goodix_fdt_mode (self, cancellable, error))
    return FALSE;
  if (!goodix_sleep_mode (self, cancellable, error))
    return FALSE;

  if (wait_for_finger)
    fpi_device_report_finger_status (device, FP_FINGER_STATUS_NEEDED);

  if (!goodix_fdt_down (self, wait_for_finger, cancellable, error))
    return FALSE;

  if (wait_for_finger)
    {
      g_autofree guint16 *raw12 = NULL;

      if (!wait_for_finger_state (device, TRUE, &raw12, error))
        {
          fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
          return FALSE;
        }

      fpi_device_report_finger_status (device, FP_FINGER_STATUS_PRESENT);
      *image = raw12_to_image (self, raw12);
      return TRUE;
    }

  fpi_device_report_finger_status (device, FP_FINGER_STATUS_PRESENT);

  return goodix_get_image (self, cancellable, image, error);
}

typedef struct
{
  gint best;
  guint valid;
  gboolean saw_invalid;
} GoodixTlsScoreResult;

typedef struct
{
  FpDevice *device;
  FpPrint *print;
} GoodixTlsVerifyData;

static void
set_print_data (FpDevice *device, FpPrint *print, GPtrArray *templates)
{
  GVariantBuilder builder;
  guint i;

  g_variant_builder_init (&builder, G_VARIANT_TYPE ("aay"));

  for (i = 0; i < templates->len; i++)
    {
      GBytes *tmpl = g_ptr_array_index (templates, i);
      gsize len;
      const guint8 *data = g_bytes_get_data (tmpl, &len);

      g_variant_builder_add (&builder, "@ay",
                             g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                                        data,
                                                        len,
                                                        1));
    }

  {
    g_autoptr(GVariant) existing_data = NULL;

    g_object_get (print, "fpi-data", &existing_data, NULL);
    if (existing_data == NULL)
      fpi_print_set_type (print, FPI_PRINT_RAW);
  }
  g_object_set (print, "fpi-data", g_variant_builder_end (&builder), NULL);
  fpi_print_set_device_stored (print, FALSE);
  (void) device;
}

static FpPrint *
create_scan_print (FpDevice *device, GoodixTlsMatchInfo *info)
{
  FpPrint *print;
  GVariantBuilder builder;
  GBytes *tmpl;

  print = fp_print_new (device);
  g_object_ref_sink (print);
  fpi_print_set_type (print, FPI_PRINT_RAW);

  g_variant_builder_init (&builder, G_VARIANT_TYPE ("aay"));
  tmpl = goodixtls_match_serialize_template (info);
  if (tmpl != NULL)
    {
      gsize len;
      const guint8 *data = g_bytes_get_data (tmpl, &len);

      g_variant_builder_add (&builder, "@ay",
                             g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                                        data,
                                                        len,
                                                        1));
      g_bytes_unref (tmpl);
    }

  g_object_set (print, "fpi-data", g_variant_builder_end (&builder), NULL);
  fpi_print_set_device_stored (print, FALSE);
  return print;
}

static void
score_templates (GoodixTlsMatchInfo *probe,
                 GVariant           *data,
                 GoodixTlsScoreResult *result)
{
  GVariantIter iter;
  GVariant *child;

  result->best = 0;
  result->valid = 0;
  result->saw_invalid = FALSE;

  if (data == NULL || !g_variant_is_of_type (data, G_VARIANT_TYPE ("aay")))
    {
      result->saw_invalid = TRUE;
      return;
    }

  g_variant_iter_init (&iter, data);
  while ((child = g_variant_iter_next_value (&iter)) != NULL)
    {
      gsize len = 0;
      const guint8 *tmpl = g_variant_get_fixed_array (child, &len, 1);

      if (tmpl == NULL || len == 0)
        {
          result->saw_invalid = TRUE;
        }
      else
        {
          int score;
          GoodixTlsSigfmTemplateStatus status;

          status = goodixtls_match_score_template (probe, tmpl, len, &score);
          if (status == GOODIX_TLS_SIGFM_TEMPLATE_OK)
            {
              result->valid++;
              result->best = MAX (result->best, score);
              fp_dbg ("SIGFM sample score: %d", score);
            }
          else
            {
              result->saw_invalid = TRUE;
              fp_dbg ("Ignoring invalid SIGFM template (status %d)", status);
            }
        }

      g_variant_unref (child);
    }
}

static gboolean
capture_match_info (FpDevice *device, gboolean enroll,
                    GoodixTlsMatchInfo **info, GError **error)
{
  FpiDeviceGoodixTls *self = FPI_GOODIX_TLS (device);
  g_autoptr(FpImage) image = NULL;
  int keypoints;

  *info = NULL;

  if (!goodix_capture_image (device, TRUE, &image, error))
    return FALSE;

  if (enroll && self->last_clipped_fraction > ENROLL_MAX_CLIPPED_FRACTION)
    {
      g_set_error (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_CENTER_FINGER,
                   "Not enough finger contact: %.1f%% of frame is empty",
                   self->last_clipped_fraction * 100.0);
      return FALSE;
    }

  *info = goodixtls_match_extract (image->data, IMAGE_PIXELS);
  if (*info == NULL)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                           "Failed to extract SIGFM features");
      return FALSE;
    }

  keypoints = goodixtls_match_keypoints_count (*info);
  if (keypoints < GOODIX_TLS_SIGFM_MIN_KEYPOINTS)
    {
      g_set_error (error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_REMOVE_FINGER,
                   "Not enough fingerprint detail: %d keypoints", keypoints);
      goodixtls_match_free_info (*info);
      *info = NULL;
      return FALSE;
    }

  fp_dbg ("SIGFM capture keypoints: %d, clipped: %.1f%%",
          keypoints, self->last_clipped_fraction * 100.0);
  return TRUE;
}

static void
goodix_usb_release (FpiDeviceGoodixTls *self)
{
  if (self->usb_dev != NULL)
    {
      if (self->claimed)
        g_usb_device_release_interface (self->usb_dev, 0,
                                        G_USB_DEVICE_CLAIM_INTERFACE_NONE,
                                        NULL);
      g_clear_object (&self->usb_dev);
    }

  self->claimed = FALSE;
  goodix_tls_free (self);
  g_clear_pointer (&self->calib_image, g_free);

  if (self->rx != NULL)
    g_byte_array_set_size (self->rx, 0);
}

/* Only needed when open fails: fp_device_open() opened the GUsbDevice for us,
 * but fpi_device_open_complete() with an error leaves it open. */
static void
goodix_usb_close (FpiDeviceGoodixTls *self)
{
  g_autoptr(GUsbDevice) usb_dev = self->usb_dev != NULL ?
                                  g_object_ref (self->usb_dev) : NULL;

  goodix_usb_release (self);

  if (usb_dev != NULL)
    g_usb_device_close (usb_dev, NULL);
}

static void
fpi_device_goodixtls_probe (FpDevice *device)
{
  GUsbDevice *usb_dev = fpi_device_get_usb_device (device);
  g_autoptr(GError) error = NULL;

  if (!g_usb_device_open (usb_dev, &error))
    goto done;

  if (!g_usb_device_reset (usb_dev, &error))
    goto close;

  if (!g_usb_device_claim_interface (usb_dev, 0,
                                     G_USB_DEVICE_CLAIM_INTERFACE_NONE,
                                     &error))
    goto close;

  g_usb_device_release_interface (usb_dev, 0,
                                  G_USB_DEVICE_CLAIM_INTERFACE_NONE, NULL);

close:
  g_usb_device_close (usb_dev, NULL);

done:
  fpi_device_probe_complete (device, NULL, NULL, g_steal_pointer (&error));
}

static void
fpi_device_goodixtls_open (FpDevice *device)
{
  FpiDeviceGoodixTls *self = FPI_GOODIX_TLS (device);
  GUsbDevice *usb_dev = fpi_device_get_usb_device (device);
  GCancellable *cancellable = fpi_device_get_cancellable (device);
  g_autoptr(GError) error = NULL;

  /* fp_device_open() already opened the GUsbDevice. */
  self->usb_dev = g_object_ref (usb_dev);

  if (!g_usb_device_set_configuration (usb_dev, 1, &error))
    goto fail;

  if (!g_usb_device_claim_interface (usb_dev, 0,
                                     G_USB_DEVICE_CLAIM_INTERFACE_NONE,
                                     &error))
    goto fail;
  self->claimed = TRUE;

  drain_usb (self);

  if (!goodix_nop (self, cancellable, &error))
    goto fail;
  if (!goodix_reset (self, cancellable, &error))
    goto fail;
  if (!goodix_read_register (self, 0x0000, 4, cancellable, &error))
    goto fail;
  if (!goodix_read_otp (self, cancellable, &error))
    goto fail;
  if (!goodix_tls_init (self, &error))
    goto fail;
  if (!goodix_tls_connect (self, cancellable, &error))
    goto fail;
  if (!goodix_upload_config (self, cancellable, &error))
    goto fail;
  if (!goodix_calibrate (self, cancellable, &error))
    goto fail;

  fpi_device_open_complete (device, NULL);
  return;

fail:
  goodix_usb_close (self);
  fpi_device_open_complete (device, g_steal_pointer (&error));
}

static void
fpi_device_goodixtls_close (FpDevice *device)
{
  FpiDeviceGoodixTls *self = FPI_GOODIX_TLS (device);

  /* fpi_device_close_complete() closes the GUsbDevice for us. */
  goodix_usb_release (self);
  fpi_device_close_complete (device, NULL);
}

static void
fpi_device_goodixtls_enroll (FpDevice *device)
{
  FpPrint *print = NULL;
  g_autoptr(GPtrArray) templates = g_ptr_array_new_with_free_func ((GDestroyNotify) g_bytes_unref);
  g_autoptr(GError) error = NULL;
  gint stages;
  gint completed = 1;

  fpi_device_get_enroll_data (device, &print);
  stages = fp_device_get_nr_enroll_stages (device);
  fpi_print_set_type (print, FPI_PRINT_RAW);

  while (completed <= stages)
    {
      GoodixTlsMatchInfo *info = NULL;
      GBytes *tmpl;

      if (!capture_match_info (device, TRUE, &info, &error))
        {
          if (g_error_matches (error, FP_DEVICE_RETRY,
                               FP_DEVICE_RETRY_REMOVE_FINGER) ||
              g_error_matches (error, FP_DEVICE_RETRY,
                               FP_DEVICE_RETRY_CENTER_FINGER) ||
              g_error_matches (error, FP_DEVICE_RETRY,
                               FP_DEVICE_RETRY_GENERAL))
            {
              fpi_device_enroll_progress (device, completed, NULL,
                                          g_steal_pointer (&error));
              continue;
            }
          goto fail;
        }

      if (templates->len > 0)
        {
          gint cross_best = 0;

          for (guint i = 0; i < templates->len; i++)
            {
              GBytes *stored = g_ptr_array_index (templates, i);
              gsize stored_len;
              const guint8 *stored_data;
              gint score = 0;

              stored_data = g_bytes_get_data (stored, &stored_len);
              if (goodixtls_match_score_template (info, stored_data,
                                                  stored_len, &score) ==
                  GOODIX_TLS_SIGFM_TEMPLATE_OK)
                cross_best = MAX (cross_best, score);
            }

          fp_dbg ("Enroll cross-match best score: %d (minimum %d)",
                  cross_best, GOODIX_TLS_ENROLL_CROSS_MIN);
          if (cross_best < GOODIX_TLS_ENROLL_CROSS_MIN)
            {
              goodixtls_match_free_info (info);
              fpi_device_enroll_progress (
                device, completed, NULL,
                fpi_device_retry_new_msg (
                  FP_DEVICE_RETRY_CENTER_FINGER,
                  "Scan does not match the enrolled finger (best score %d)",
                  cross_best));
              continue;
            }
        }

      tmpl = goodixtls_match_serialize_template (info);
      goodixtls_match_free_info (info);
      if (tmpl == NULL)
        {
          g_set_error_literal (&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                               "Failed to serialize SIGFM features");
          goto fail;
        }

      g_ptr_array_add (templates, tmpl);
      fpi_device_enroll_progress (device, completed, print, NULL);
      completed++;

      if (completed <= stages)
        {
          fpi_device_enroll_progress (
            device, completed, NULL,
            fpi_device_retry_new_msg (FP_DEVICE_RETRY_REMOVE_FINGER,
                                      "Please remove your finger from the sensor"));

          if (!wait_for_finger_state (device, FALSE, NULL, &error))
            {
              fpi_device_enroll_progress (device, completed, NULL,
                                          g_steal_pointer (&error));
              continue;
            }
        }
    }

  set_print_data (device, print, templates);
  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_enroll_complete (device, g_object_ref (print), NULL);
  return;

fail:
  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_action_error (device, g_steal_pointer (&error));
}

static void
goodix_verify_run (FpDevice *device, FpPrint *print)
{
  GoodixTlsMatchInfo *info = NULL;
  g_autoptr(FpPrint) scan = NULL;
  g_autoptr(GError) error = NULL;
  GoodixTlsScoreResult result;
  gboolean success = FALSE;
  int best_seen = 0;
  guint near_matches = 0;
  int keypoints;

  for (guint attempt = 1; attempt <= VERIFY_CAPTURE_ATTEMPTS; attempt++)
    {
      if (!capture_match_info (device, FALSE, &info, &error))
        {
          gboolean retry_capture =
            g_error_matches (error, FP_DEVICE_RETRY,
                             FP_DEVICE_RETRY_REMOVE_FINGER) ||
            g_error_matches (error, FP_DEVICE_RETRY,
                             FP_DEVICE_RETRY_GENERAL);

          if (retry_capture && attempt < VERIFY_CAPTURE_ATTEMPTS)
            {
              fp_dbg ("Verify capture attempt %u needs retry", attempt);
              g_clear_error (&error);
              fpi_device_report_finger_status (device,
                                               FP_FINGER_STATUS_NONE);
              g_usleep (200000);
              continue;
            }

          if (retry_capture)
            {
              fpi_device_verify_report (device, FPI_MATCH_ERROR, NULL,
                                        g_steal_pointer (&error));
              success = TRUE;
            }
          goto out;
        }

      {
        g_autoptr(GVariant) data = NULL;

        g_object_get (print, "fpi-data", &data, NULL);
        score_templates (info, data, &result);
      }

      if (result.valid == 0 && result.saw_invalid)
        {
          g_set_error_literal (&error, FP_DEVICE_ERROR,
                               FP_DEVICE_ERROR_DATA_INVALID,
                               "No valid SIGFM templates in enrolled print");
          goto out;
        }

      best_seen = MAX (best_seen, result.best);
      if (result.best >= VERIFY_NEAR_MATCH_MIN)
        near_matches++;

      if (best_seen >= GOODIX_TLS_SIGFM_BEST_MIN ||
          near_matches >= VERIFY_NEAR_MATCH_COUNT)
        break;

      if (attempt < VERIFY_CAPTURE_ATTEMPTS)
        {
          fp_dbg ("Verify attempt %u best score %d/%d near=%u, retrying",
                  attempt, result.best, best_seen, near_matches);
          goodixtls_match_free_info (info);
          info = NULL;
          fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
          g_usleep (100000);
        }
    }

  scan = create_scan_print (device, info);
  keypoints = goodixtls_match_keypoints_count (info);
  g_print ("Verify: keypoints=%d templates=%u best=%d/%d near=%u minimum=%d\n",
           keypoints, result.valid, result.best, best_seen, near_matches,
           GOODIX_TLS_SIGFM_BEST_MIN);

  fpi_device_verify_report (device,
                            best_seen >= GOODIX_TLS_SIGFM_BEST_MIN ||
                            near_matches >= VERIFY_NEAR_MATCH_COUNT ?
                            FPI_MATCH_SUCCESS : FPI_MATCH_FAIL,
                            scan, NULL);
  success = TRUE;

out:
  g_clear_pointer (&info, goodixtls_match_free_info);
  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  if (success)
    fpi_device_verify_complete (device, NULL);
  else
    fpi_device_action_error (device, g_steal_pointer (&error));
}

static gboolean
goodix_verify_idle_cb (gpointer user_data)
{
  GoodixTlsVerifyData *data = user_data;

  goodix_verify_run (data->device, data->print);

  g_object_unref (data->device);
  g_object_unref (data->print);
  g_free (data);
  return G_SOURCE_REMOVE;
}

static void
fpi_device_goodixtls_verify (FpDevice *device)
{
  FpPrint *print = NULL;
  GoodixTlsVerifyData *data;

  fpi_device_get_verify_data (device, &print);

  /* fprintd ignores VerifyStatus until the VerifyStart D-Bus reply has been
   * processed. Defer the capture so the reply and VerifyFingerSelected are
   * delivered before we report the match. */
  data = g_new0 (GoodixTlsVerifyData, 1);
  data->device = g_object_ref (device);
  data->print = g_object_ref (print);
  g_timeout_add (50, goodix_verify_idle_cb, data);
}

static void
fpi_device_goodixtls_identify (FpDevice *device)
{
  GPtrArray *gallery = NULL;
  GoodixTlsMatchInfo *info = NULL;
  g_autoptr(FpPrint) scan = NULL;
  g_autoptr(GError) error = NULL;
  FpPrint *match = NULL;
  GoodixTlsScoreResult result;
  guint valid_templates = 0;
  gboolean saw_invalid_template = FALSE;
  gint best_score = 0;
  gint best_match_score = 0;
  gboolean success = FALSE;
  int keypoints;

  fpi_device_get_identify_data (device, &gallery);

  if (!capture_match_info (device, FALSE, &info, &error))
    {
      if (g_error_matches (error, FP_DEVICE_RETRY,
                           FP_DEVICE_RETRY_REMOVE_FINGER))
        {
          fpi_device_identify_report (device, NULL, NULL,
                                      g_steal_pointer (&error));
          success = TRUE;
        }
      goto out;
    }

  for (guint i = 0; gallery != NULL && i < gallery->len; i++)
    {
      FpPrint *tmpl = g_ptr_array_index (gallery, i);
      g_autoptr(GVariant) data = NULL;

      g_object_get (tmpl, "fpi-data", &data, NULL);
      score_templates (info, data, &result);

      valid_templates += result.valid;
      saw_invalid_template |= result.saw_invalid;
      best_score = MAX (best_score, result.best);

      if (result.best >= GOODIX_TLS_SIGFM_BEST_MIN &&
          result.best > best_match_score)
        {
          best_match_score = result.best;
          match = tmpl;
        }
    }

  if (valid_templates == 0 && saw_invalid_template)
    {
      g_set_error_literal (&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID,
                           "No valid SIGFM templates in gallery");
      goto out;
    }

  scan = create_scan_print (device, info);
  keypoints = goodixtls_match_keypoints_count (info);
  g_print ("Identify: keypoints=%d valid_templates=%u best=%d minimum=%d\n",
           keypoints, valid_templates, best_score,
           GOODIX_TLS_SIGFM_BEST_MIN);
  fp_dbg ("Identify best SIGFM score: %d (minimum %d)",
          best_score, GOODIX_TLS_SIGFM_BEST_MIN);

  fpi_device_identify_report (device, match, scan, NULL);
  success = TRUE;

out:
  g_clear_pointer (&info, goodixtls_match_free_info);
  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  if (success)
    fpi_device_identify_complete (device, NULL);
  else
    fpi_device_action_error (device, g_steal_pointer (&error));
}

static void
fpi_device_goodixtls_capture (FpDevice *device)
{
  gboolean wait_for_finger = TRUE;
  g_autoptr(FpImage) image = NULL;
  g_autoptr(GError) error = NULL;

  fpi_device_get_capture_data (device, &wait_for_finger);

  if (!goodix_capture_image (device, wait_for_finger, &image, &error))
    goto fail;

  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_capture_complete (device, g_steal_pointer (&image), NULL);
  return;

fail:
  fpi_device_report_finger_status (device, FP_FINGER_STATUS_NONE);
  fpi_device_action_error (device, g_steal_pointer (&error));
}

static void
fpi_device_goodixtls_cancel (FpDevice *device)
{
  (void) device;
}

static void
fpi_device_goodixtls_suspend (FpDevice *device)
{
  fpi_device_suspend_complete (device, NULL);
}

static void
fpi_device_goodixtls_resume (FpDevice *device)
{
  fpi_device_resume_complete (device, NULL);
}

static void
fpi_device_goodixtls_init (FpiDeviceGoodixTls *self)
{
  self->ep_in = 0x82;
  self->ep_out = 0x01;
  self->rx = g_byte_array_new ();
}

static void
fpi_device_goodixtls_dispose (GObject *object)
{
  FpiDeviceGoodixTls *self = FPI_GOODIX_TLS (object);

  goodix_usb_release (self);
  g_clear_pointer (&self->rx, g_byte_array_unref);

  G_OBJECT_CLASS (fpi_device_goodixtls_parent_class)->dispose (object);
}

static void
fpi_device_goodixtls_class_init (FpiDeviceGoodixTlsClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->dispose = fpi_device_goodixtls_dispose;

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = "Goodix TLS Driver for 27c6:55a4";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = driver_ids;
  dev_class->nr_enroll_stages = DEFAULT_ENROLL_SAMPLES;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;

  dev_class->probe = fpi_device_goodixtls_probe;
  dev_class->open = fpi_device_goodixtls_open;
  dev_class->close = fpi_device_goodixtls_close;
  dev_class->enroll = fpi_device_goodixtls_enroll;
  dev_class->verify = fpi_device_goodixtls_verify;
  dev_class->identify = fpi_device_goodixtls_identify;
  dev_class->capture = fpi_device_goodixtls_capture;
  dev_class->cancel = fpi_device_goodixtls_cancel;
  dev_class->suspend = fpi_device_goodixtls_suspend;
  dev_class->resume = fpi_device_goodixtls_resume;

  fpi_device_class_auto_initialize_features (dev_class);
}

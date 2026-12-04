/*
 * Goodix TLS fingerprint driver for 27c6:55a4
 * Copyright (C) 2025
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#pragma once

#include "fpi-device.h"
#include "fpi-log.h"

#include <openssl/bio.h>
#include <openssl/ssl.h>

#define FP_COMPONENT "goodixtls"
#define DEFAULT_ENROLL_SAMPLES 16

G_DECLARE_FINAL_TYPE (FpiDeviceGoodixTls, fpi_device_goodixtls, FPI, GOODIX_TLS, FpDevice)

struct _FpiDeviceGoodixTls
{
  FpDevice parent;

  GUsbDevice *usb_dev;
  guint8 ep_in;
  guint8 ep_out;
  gboolean claimed;

  GByteArray *rx;
  guint16 *calib_image;
  gdouble last_clipped_fraction;

  SSL_CTX *ssl_ctx;
  SSL *ssl;
  BIO *ssl_in;
  BIO *ssl_out;
};

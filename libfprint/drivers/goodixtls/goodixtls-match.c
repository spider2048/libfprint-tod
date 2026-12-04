/*
 * SIGFM feature extraction and template handling for the 27c6:55a4 driver.
 * Copyright (C) 2025
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#include "goodixtls-match.h"

#include "sigfm/sigfm.hpp"

#include <string.h>

#define TEMPLATE_MAGIC      "G55S"
#define TEMPLATE_MAGIC_LEN  4
#define TEMPLATE_VERSION    1
#define TEMPLATE_HEADER_LEN (TEMPLATE_MAGIC_LEN + sizeof (guint16))
#define TEMPLATE_MAX_LEN    (1024 * 1024)

GoodixTlsMatchInfo *
goodixtls_match_extract (const guint8 *image,
                         gsize         image_len)
{
  if (image == NULL || image_len < GOODIX_TLS_MATCH_PIXELS)
    return NULL;

  return sigfm_extract (image, GOODIX_TLS_MATCH_WIDTH, GOODIX_TLS_MATCH_HEIGHT);
}

int
goodixtls_match_keypoints_count (GoodixTlsMatchInfo *info)
{
  return sigfm_keypoints_count (info);
}

void
goodixtls_match_free_info (GoodixTlsMatchInfo *info)
{
  sigfm_free_info (info);
}

GBytes *
goodixtls_match_serialize_template (GoodixTlsMatchInfo *info)
{
  guint8 *feature;
  guint8 *tmpl;
  guint16 version;
  int feature_len;

  if (info == NULL)
    return NULL;

  feature = sigfm_serialize_binary (info, &feature_len);
  if (feature == NULL || feature_len <= 0 ||
      feature_len > TEMPLATE_MAX_LEN - TEMPLATE_HEADER_LEN)
    {
      g_free (feature);
      return NULL;
    }

  tmpl = g_malloc (TEMPLATE_HEADER_LEN + feature_len);
  memcpy (tmpl, TEMPLATE_MAGIC, TEMPLATE_MAGIC_LEN);
  version = GUINT16_TO_LE (TEMPLATE_VERSION);
  memcpy (tmpl + TEMPLATE_MAGIC_LEN, &version, sizeof (version));
  memcpy (tmpl + TEMPLATE_HEADER_LEN, feature, feature_len);
  g_free (feature);

  return g_bytes_new_take (tmpl, TEMPLATE_HEADER_LEN + feature_len);
}

static SigfmImgInfo *
deserialize_template (const guint8              *tmpl,
                      gsize                      tmpl_len,
                      GoodixTlsSigfmTemplateStatus *status)
{
  guint16 version;
  gsize feature_len;

  *status = GOODIX_TLS_SIGFM_TEMPLATE_INVALID;

  if (tmpl == NULL || tmpl_len <= TEMPLATE_HEADER_LEN ||
      tmpl_len > TEMPLATE_MAX_LEN ||
      memcmp (tmpl, TEMPLATE_MAGIC, TEMPLATE_MAGIC_LEN) != 0)
    {
      *status = GOODIX_TLS_SIGFM_TEMPLATE_INCOMPATIBLE;
      return NULL;
    }

  memcpy (&version, tmpl + TEMPLATE_MAGIC_LEN, sizeof (version));
  if (GUINT16_FROM_LE (version) != TEMPLATE_VERSION)
    {
      *status = GOODIX_TLS_SIGFM_TEMPLATE_INCOMPATIBLE;
      return NULL;
    }

  feature_len = tmpl_len - TEMPLATE_HEADER_LEN;
  if (feature_len > G_MAXINT)
    return NULL;

  return sigfm_deserialize_binary (tmpl + TEMPLATE_HEADER_LEN,
                                   (int) feature_len);
}

GoodixTlsSigfmTemplateStatus
goodixtls_match_score_template (GoodixTlsMatchInfo *probe,
                                const guint8      *tmpl,
                                gsize              tmpl_len,
                                int               *score)
{
  GoodixTlsSigfmTemplateStatus status;
  SigfmImgInfo *enrolled;

  *score = 0;

  if (probe == NULL)
    return GOODIX_TLS_SIGFM_TEMPLATE_INVALID;

  enrolled = deserialize_template (tmpl, tmpl_len, &status);
  if (enrolled == NULL)
    return status;

  status = GOODIX_TLS_SIGFM_TEMPLATE_OK;
  *score = sigfm_match_score (probe, enrolled);
  sigfm_free_info (enrolled);

  if (*score < 0)
    {
      *score = 0;
      return GOODIX_TLS_SIGFM_TEMPLATE_INVALID;
    }

  return GOODIX_TLS_SIGFM_TEMPLATE_OK;
}

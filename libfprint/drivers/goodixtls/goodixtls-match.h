/*
 * SIGFM feature extraction and template handling for the 27c6:55a4 driver.
 * Copyright (C) 2025
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#pragma once

#include <glib.h>

#define GOODIX_TLS_MATCH_WIDTH  108
#define GOODIX_TLS_MATCH_HEIGHT 88
#define GOODIX_TLS_MATCH_PIXELS (GOODIX_TLS_MATCH_WIDTH * GOODIX_TLS_MATCH_HEIGHT)

/* Minimum keypoints for a capture to be usable for matching. */
#define GOODIX_TLS_SIGFM_MIN_KEYPOINTS 20
/* Minimum score from any single enrolled sample to accept a match. */
#define GOODIX_TLS_SIGFM_BEST_MIN 30
/* Lower gate used while enrolling to reject unrelated captures. */
#define GOODIX_TLS_ENROLL_CROSS_MIN 20

typedef struct SigfmImgInfo GoodixTlsMatchInfo;

typedef enum {
  GOODIX_TLS_SIGFM_TEMPLATE_OK,
  GOODIX_TLS_SIGFM_TEMPLATE_INCOMPATIBLE,
  GOODIX_TLS_SIGFM_TEMPLATE_INVALID,
} GoodixTlsSigfmTemplateStatus;

GoodixTlsMatchInfo *goodixtls_match_extract (const guint8 *image,
                                             gsize         image_len);

int goodixtls_match_keypoints_count (GoodixTlsMatchInfo *info);

void goodixtls_match_free_info (GoodixTlsMatchInfo *info);

/* Returns a driver-owned template with a magic/version header. */
GBytes *goodixtls_match_serialize_template (GoodixTlsMatchInfo *info);

/* Scores a probe against one serialized template. On OK, *score is set. */
GoodixTlsSigfmTemplateStatus goodixtls_match_score_template (GoodixTlsMatchInfo *probe,
                                                             const guint8      *tmpl,
                                                             gsize              tmpl_len,
                                                             int               *score);

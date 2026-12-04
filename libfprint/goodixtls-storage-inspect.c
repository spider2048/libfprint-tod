/*
 * Development helper: dump SIGFM templates stored in the examples'
 * test-storage.variant file. Built by Meson only when goodixtls is enabled.
 */

#include "fprint.h"

#include <glib.h>
#include <stdio.h>
#include <string.h>

typedef struct SigfmImgInfo SigfmImgInfo;

extern SigfmImgInfo *sigfm_deserialize_binary (const unsigned char *bytes, int len);
extern int sigfm_keypoints_count (SigfmImgInfo *info);
extern int sigfm_match_score (SigfmImgInfo *frame, SigfmImgInfo *enrolled);
extern void sigfm_free_info (SigfmImgInfo *info);

int
main (int argc, char **argv)
{
  g_autoptr(GError) error = NULL;
  g_autofree gchar *contents = NULL;
  gsize length = 0;
  GVariant *dict;
  GVariantIter iter;
  const gchar *key;
  GVariant *value;

  if (argc != 2)
    {
      fprintf (stderr, "usage: %s STORAGE_FILE\n", argv[0]);
      return 1;
    }

  if (!g_file_get_contents (argv[1], &contents, &length, &error))
    {
      fprintf (stderr, "read failed: %s\n", error->message);
      return 1;
    }

  dict = g_variant_new_from_data (G_VARIANT_TYPE_VARDICT, contents, length,
                                  FALSE, NULL, NULL);
  dict = g_variant_get_normal_form (dict);

  g_variant_iter_init (&iter, dict);
  while (g_variant_iter_next (&iter, "{&sv}", &key, &value))
    {
      g_autofree gchar *type_string = g_variant_get_type_string (value);
      GVariant *array;
      const guchar *raw;
      gsize raw_len;
      FpPrint *print;
      GVariant *fp_data = NULL;

      printf ("entry %s value type %s\n", key, type_string);
      if (g_str_equal (type_string, "v"))
        array = g_variant_get_variant (value);
      else
        array = g_variant_ref (value);

      raw = g_variant_get_fixed_array (array, &raw_len, 1);
      print = fp_print_deserialize (raw, raw_len, &error);
      if (print == NULL)
        {
          fprintf (stderr, "%s: deserialize failed: %s\n", key, error->message);
          g_clear_error (&error);
          g_variant_unref (array);
          g_variant_unref (value);
          continue;
        }

      g_object_get (print, "fpi-data", &fp_data, NULL);
      printf ("%s: driver=%s device=%s\n",
              key, fp_print_get_driver (print), fp_print_get_device_id (print));

      if (fp_data != NULL && g_variant_check_format_string (fp_data, "aay", FALSE))
        {
          gsize n = g_variant_n_children (fp_data);
          gsize i;

          SigfmImgInfo **infos;

          printf ("  templates=%zu\n", n);
          infos = g_new0 (SigfmImgInfo *, n);
          for (i = 0; i < n; i++)
            {
              GVariant *child = g_variant_get_child_value (fp_data, i);
              const guchar *tmpl;
              gsize tmpl_len;

              tmpl = g_variant_get_fixed_array (child, &tmpl_len, 1);
              if (tmpl_len > 6 && memcmp (tmpl, "G55S", 4) == 0)
                {
                  infos[i] = sigfm_deserialize_binary (tmpl + 6,
                                                       (int) (tmpl_len - 6));

                  printf ("  [%zu] len=%zu keypoints=%d self=%d\n", i, tmpl_len,
                          infos[i] != NULL ? sigfm_keypoints_count (infos[i]) : -1,
                          infos[i] != NULL ? sigfm_match_score (infos[i], infos[i]) : -1);
                }
              else
                printf ("  [%zu] len=%zu invalid header\n", i, tmpl_len);

              g_variant_unref (child);
            }

          for (i = 0; i < n; i++)
            {
              gsize j;

              if (infos[i] == NULL)
                continue;
              for (j = i + 1; j < n; j++)
                {
                  int score = infos[j] ? sigfm_match_score (infos[i], infos[j]) : -1;

                  printf ("  score [%zu,%zu] = %d\n", i, j, score);
                }
            }

          for (i = 0; i < n; i++)
            {
              if (infos[i] != NULL)
                sigfm_free_info (infos[i]);
            }
          g_free (infos);
        }
      else
        printf ("  no aay fpi-data\n");

      if (fp_data != NULL)
        g_variant_unref (fp_data);
      g_object_unref (print);
      g_variant_unref (array);
      g_variant_unref (value);
    }

  g_variant_unref (dict);
  return 0;
}

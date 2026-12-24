/* shardcap.c
 * Split a capture file by pair of hosts, so that several programs can
 * decode the pieces at the same time, and write a map of the packet numbers.
 *
 * Copyright 2026 the Wiretrail authors
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN  LOG_DOMAIN_MAIN

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <glib.h>

#include <ws_exit_codes.h>
#include <wsutil/ws_getopt.h>

#include <wiretap/wtap.h>
#include <wiretap/wtap_opttypes.h>
#include <wiretap/pcapng_module.h>

#include <app/application_flavor.h>
#include <wsutil/clopts_common.h>
#include <wsutil/cmdarg_err.h>
#include <wsutil/file_util.h>
#include <wsutil/filesystem.h>
#include <wsutil/pint.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/strtoi.h>
#include <wsutil/version_info.h>
#include <wsutil/wslog.h>

#include "ui/failure_message.h"

#define OUTPUT_FILE_ERROR 1

#define DEFAULT_PARTS 8
#define MAX_PARTS     256

/* A packet costs time to decode even if it is small. */
#define PACKET_COST   200

/* Longest key: two IPv6 addresses. */
#define PAIR_KEY_LEN  32

typedef struct {
    char        *filename;
    wtap_dumper *pdh;
    uint32_t     packets;
    uint64_t     load;
} part_t;

typedef struct {
    uint8_t      bytes[PAIR_KEY_LEN];
} pair_key_t;

static void
print_usage(FILE *output)
{
    fprintf(output, "\n");
    fprintf(output, "Usage: shardcap [options] <infile> <outprefix>\n");
    fprintf(output, "\n");
    fprintf(output, "Packets between the same two hosts go to the same part, in their order.\n");
    fprintf(output, "Packets without a clear pair of hosts (ARP, DHCP, broadcast, multicast\n");
    fprintf(output, "and link types this program does not know) stay together in part 0.\n");
    fprintf(output, "The parts are pcapng files named <outprefix>-00.pcapng and so on.\n");
    fprintf(output, "\n");
    fprintf(output, "Options:\n");
    fprintf(output, "  -n <parts>        number of parts, 2 to %d (default %d)\n", MAX_PARTS, DEFAULT_PARTS);
    fprintf(output, "  -m <mapfile>      write the map there instead of <outprefix>-map.csv.\n");
    fprintf(output, "                    Each line has: packet, part, packet in part\n");
    fprintf(output, "  -q                don't print a summary.\n");
    fprintf(output, "  -h, --help        display this help and exit.\n");
    fprintf(output, "  -v, --version     print version information and exit.\n");
}

static unsigned
pair_hash(const void *v)
{
    const pair_key_t *key = (const pair_key_t *)v;
    uint32_t h = 2166136261U;

    for (unsigned i = 0; i < PAIR_KEY_LEN; i++) {
        h = (h ^ key->bytes[i]) * 16777619U;
    }
    return h;
}

static gboolean
pair_equal(const void *a, const void *b)
{
    return memcmp(a, b, sizeof(pair_key_t)) == 0;
}

static void
pair_set(pair_key_t *key, const uint8_t *a, const uint8_t *b, unsigned len)
{
    memset(key, 0, sizeof *key);
    if (memcmp(a, b, len) > 0) {
        const uint8_t *swap = a;
        a = b;
        b = swap;
    }
    memcpy(key->bytes, a, len);
    memcpy(key->bytes + PAIR_KEY_LEN / 2, b, len);
}

/* Does this IPv4 packet belong to a conversation of two hosts? */
static bool
ipv4_pair(const uint8_t *ip, uint32_t len, pair_key_t *key, bool nested)
{
    uint32_t hlen;

    if (len < 20 || (ip[0] >> 4) != 4) {
        return false;
    }
    hlen = (ip[0] & 0x0F) * 4;
    if (hlen < 20) {
        return false;
    }
    if (pntohu32(ip + 12) == 0 || pntohu32(ip + 16) == 0xFFFFFFFF || (ip[16] >> 4) == 14) {
        return false;
    }
    /* Only the first fragment has ports, and only if they were captured. */
    if ((pntohu16(ip + 6) & 0x1FFF) == 0 && len >= hlen + 8) {
        const uint8_t *l4 = ip + hlen;

        if (ip[9] == 17) {
            uint16_t sport = pntohu16(l4), dport = pntohu16(l4 + 2);

            if (sport == 67 || sport == 68 || dport == 67 || dport == 68) {
                return false;
            }
        }
        /* An error report belongs to the traffic it is about. */
        if (ip[9] == 1 && !nested &&
                (l4[0] == 3 || l4[0] == 4 || l4[0] == 5 || l4[0] == 11 || l4[0] == 12) &&
                ipv4_pair(l4 + 8, len - hlen - 8, key, true)) {
            return true;
        }
    }
    pair_set(key, ip + 12, ip + 16, 4);
    return true;
}

static bool
ipv6_pair(const uint8_t *ip, uint32_t len, pair_key_t *key, bool nested)
{
    if (len < 40 || (ip[0] >> 4) != 6 || ip[24] == 0xFF) {
        return false;
    }
    if (ip[6] == 58 && !nested && len >= 48 && ip[40] < 128 &&
            ipv6_pair(ip + 48, len - 48, key, true)) {
        return true;
    }
    pair_set(key, ip + 8, ip + 24, 16);
    return true;
}

static bool
ip_pair(const uint8_t *data, uint32_t len, pair_key_t *key)
{
    if (len == 0) {
        return false;
    }
    return (data[0] >> 4) == 6 ? ipv6_pair(data, len, key, false) : ipv4_pair(data, len, key, false);
}

/* Finds the two hosts of a packet. Returns false if there is no clear pair. */
static bool
find_pair(int encap, const uint8_t *data, uint32_t len, pair_key_t *key)
{
    uint32_t offset;
    uint16_t type;

    switch (encap) {

    case WTAP_ENCAP_ETHERNET:
        if (len < 14) {
            return false;
        }
        type = pntohu16(data + 12);
        offset = 14;
        while ((type == 0x8100 || type == 0x88A8 || type == 0x9100) && len >= offset + 4) {
            type = pntohu16(data + offset + 2);
            offset += 4;
        }
        break;

    case WTAP_ENCAP_SLL:
        if (len < 16) {
            return false;
        }
        type = pntohu16(data + 14);
        offset = 16;
        break;

    case WTAP_ENCAP_SLL2:
        if (len < 20) {
            return false;
        }
        type = pntohu16(data);
        offset = 20;
        break;

    case WTAP_ENCAP_NULL:
    case WTAP_ENCAP_LOOP:
        return len > 4 && ip_pair(data + 4, len - 4, key);

    case WTAP_ENCAP_RAW_IP:
    case WTAP_ENCAP_RAW_IP4:
    case WTAP_ENCAP_RAW_IP6:
        return ip_pair(data, len, key);

    default:
        return false;
    }

    if (type != 0x0800 && type != 0x86DD) {
        return false;
    }
    return ip_pair(data + offset, len - offset, key);
}

/* Tells every part about interfaces that turned up since the last call. */
static bool
add_new_idbs(wtap *wth, part_t *parts, unsigned num_parts, int *err, char **err_info)
{
    wtap_block_t if_data;

    while ((if_data = wtap_get_next_interface_description(wth)) != NULL) {
        for (unsigned i = 0; i < num_parts; i++) {
            if (!wtap_dump_add_idb(parts[i].pdh, if_data, err, err_info)) {
                return false;
            }
        }
    }
    return true;
}

int
main(int argc, char *argv[])
{
    char                 *configuration_init_error;
    static const struct ws_option long_options[] = {
        {"help", ws_no_argument, NULL, 'h'},
        {"version", ws_no_argument, NULL, 'v'},
        LONGOPT_WSLOG
        {0, 0, 0, 0 }
    };
#define OPTSTRING "hm:n:qv"
    static const char     optstring[] = OPTSTRING;
    int                   opt;
    const char           *infile, *prefix;
    char                 *map_name = NULL;
    FILE                 *map = NULL;
    wtap                 *wth = NULL;
    wtap_dump_params      params = WTAP_DUMP_PARAMS_INIT;
    wtap_rec              rec;
    int                   err = 0;
    char                 *err_info = NULL;
    int64_t               data_offset;
    uint16_t              num_parts = DEFAULT_PARTS;
    unsigned              opened = 0;
    part_t               *parts = NULL;
    GHashTable           *pairs = NULL;
    uint32_t              packets = 0;
    bool                  quiet = false;
    int                   ret = EXIT_SUCCESS;
    const struct file_extension_info *file_extensions;
    unsigned              num_extensions;

    g_set_prgname("shardcap");
    cmdarg_err_init(stderr_cmdarg_err, stderr_cmdarg_err_cont);
    ws_log_init(vcmdarg_err, "Shardcap Debug Console");
    ws_log_parse_args(&argc, argv, optstring, long_options, vcmdarg_err, WS_EXIT_INVALID_OPTION);
    init_process_policies();

    configuration_init_error = configuration_init(argv[0], "wireshark");
    if (configuration_init_error != NULL) {
        cmdarg_err("Can't get pathname of directory containing the shardcap program: %s.",
                   configuration_init_error);
        g_free(configuration_init_error);
    }
    ws_init_version_info("Shardcap", NULL, application_get_vcs_version_info, NULL, NULL);
    init_report_failure_message("shardcap");

    application_file_extensions(&file_extensions, &num_extensions);
    wtap_init(true, application_configuration_environment_prefix(), file_extensions, num_extensions);

    while ((opt = ws_getopt_long(argc, argv, optstring, long_options, NULL)) != -1) {
        switch (opt) {
        case 'n':
            if (!ws_strtou16(ws_optarg, NULL, &num_parts) || num_parts < 2 || num_parts > MAX_PARTS) {
                cmdarg_err("The number of parts has to be between 2 and %d.", MAX_PARTS);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;
        case 'm':
            g_free(map_name);
            map_name = g_strdup(ws_optarg);
            break;
        case 'q':
            quiet = true;
            break;
        case 'h':
            show_help_header("Split a capture file by pair of hosts.");
            print_usage(stdout);
            goto clean_exit;
        case 'v':
            show_version();
            goto clean_exit;
        case '?':
        default:
            if (ws_log_is_wslog_arg(opt)) {
                break;
            }
            print_usage(stderr);
            ret = WS_EXIT_INVALID_OPTION;
            goto clean_exit;
        }
    }
    if (argc - ws_optind != 2) {
        print_usage(stderr);
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }
    infile = argv[ws_optind];
    prefix = argv[ws_optind + 1];

    wth = wtap_open_offline(infile, WTAP_TYPE_AUTO, &err, &err_info, false,
                            application_configuration_environment_prefix());
    if (wth == NULL) {
        report_cfile_open_failure(infile, err, err_info);
        ret = WS_EXIT_OPEN_ERROR;
        goto clean_exit;
    }

    if (map_name == NULL) {
        map_name = ws_strdup_printf("%s-map.csv", prefix);
    }
    map = ws_fopen(map_name, "w");
    if (map == NULL) {
        cmdarg_err("The file \"%s\" could not be created: %s.", map_name, g_strerror(errno));
        ret = OUTPUT_FILE_ERROR;
        goto clean_exit;
    }
    fprintf(map, "packet,part,packet_in_part\n");

    wtap_dump_params_init_no_idbs(&params, wth);
    parts = g_new0(part_t, num_parts);
    for (opened = 0; opened < num_parts; opened++) {
        part_t *part = &parts[opened];

        part->filename = ws_strdup_printf("%s-%02u.pcapng", prefix, opened);
        part->pdh = wtap_dump_open(part->filename, wtap_pcapng_file_type_subtype(),
                                   WS_FILE_UNCOMPRESSED, &params, &err, &err_info);
        if (part->pdh == NULL) {
            report_cfile_dump_open_failure(part->filename, err, err_info,
                                           wtap_pcapng_file_type_subtype());
            g_free(part->filename);
            ret = OUTPUT_FILE_ERROR;
            goto clean_exit;
        }
    }

    pairs = g_hash_table_new_full(pair_hash, pair_equal, g_free, NULL);
    wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
    while (wtap_read(wth, &rec, &err, &err_info, &data_offset)) {
        unsigned  chosen = 0;
        part_t   *part;

        packets++;
        if (!add_new_idbs(wth, parts, num_parts, &err, &err_info)) {
            report_cfile_write_failure(infile, prefix, err, err_info, packets,
                                       wtap_pcapng_file_type_subtype());
            ret = OUTPUT_FILE_ERROR;
            break;
        }

        if (rec.rec_type == REC_TYPE_PACKET) {
            pair_key_t key;

            if (find_pair(rec.rec_header.packet_header.pkt_encap, ws_buffer_start_ptr(&rec.data),
                          rec.rec_header.packet_header.caplen, &key)) {
                void *known = g_hash_table_lookup(pairs, &key);

                if (known != NULL) {
                    chosen = GPOINTER_TO_UINT(known);
                } else {
                    /* A new pair goes to the part with the least to do so far. */
                    chosen = 1;
                    for (unsigned i = 2; i < num_parts; i++) {
                        if (parts[i].load < parts[chosen].load) {
                            chosen = i;
                        }
                    }
                    g_hash_table_insert(pairs, g_memdup2(&key, sizeof key), GUINT_TO_POINTER(chosen));
                }
            }
        }

        part = &parts[chosen];
        if (!wtap_dump(part->pdh, &rec, &err, &err_info)) {
            report_cfile_write_failure(infile, part->filename, err, err_info, packets,
                                       wtap_pcapng_file_type_subtype());
            ret = OUTPUT_FILE_ERROR;
            break;
        }
        part->packets++;
        part->load += PACKET_COST + (rec.rec_type == REC_TYPE_PACKET ? rec.rec_header.packet_header.caplen : 0);
        fprintf(map, "%u,%u,%u\n", packets, chosen, part->packets);
        wtap_rec_reset(&rec);
    }
    wtap_rec_cleanup(&rec);
    if (err != 0 && ret == EXIT_SUCCESS) {
        /* What was read up to here is good, and the caller should know that there is less than expected. */
        report_cfile_read_failure(infile, err, err_info);
        ret = 2;
    }

    if (!quiet) {
        fprintf(stderr, "%u packets, %u pairs of hosts\n", packets, g_hash_table_size(pairs));
        for (unsigned i = 0; i < num_parts; i++) {
            fprintf(stderr, "  %s: %u packets\n", parts[i].filename, parts[i].packets);
        }
    }

clean_exit:
    for (unsigned i = 0; i < opened; i++) {
        if (!wtap_dump_close(parts[i].pdh, NULL, &err, &err_info)) {
            report_cfile_close_failure(parts[i].filename, err, err_info);
            ret = OUTPUT_FILE_ERROR;
        }
        g_free(parts[i].filename);
    }
    g_free(parts);
    if (map != NULL && fclose(map) != 0) {
        cmdarg_err("The map could not be written: %s.", g_strerror(errno));
        ret = OUTPUT_FILE_ERROR;
    }
    g_free(map_name);
    if (pairs != NULL) {
        g_hash_table_destroy(pairs);
    }
    wtap_dump_params_cleanup(&params);
    if (wth != NULL) {
        wtap_close(wth);
    }
    wtap_cleanup();
    free_progdirs();
    return ret;
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */

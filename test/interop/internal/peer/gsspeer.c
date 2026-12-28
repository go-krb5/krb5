// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// gsspeer is one side of a GSS-API context, which it establishes over its standard input and output. Every token is
// preceded by its length as a 32 bit integer in network order.
//
//	gsspeer init krb5|spnego SERVICE@HOST [deleg] [bind=DATA] [echo|mic]
//	gsspeer accept [bind=DATA] [echo|mic]
//
// The initiator then wraps a message, and the acceptor answers with one that it wraps: the name of the initiator, what
// was delegated and the message, separated by "|". With echo, either side instead wraps every message it gets again, and
// encrypts it if it was encrypted. With mic, it gets a message and then its MIC, and answers with a MIC of its own.
// With bind, DATA is the application data of the channel binding.

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HEIMDAL
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#include <gssapi/gssapi_spnego.h>
#else
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#endif

static gss_OID_desc krb5 = {9, "\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"};
static gss_OID_desc spnego = {6, "\x2b\x06\x01\x05\x05\x02"};

static struct gss_channel_bindings_struct bindings;
static gss_channel_bindings_t binding = GSS_C_NO_CHANNEL_BINDINGS;
static const char *mode = "";

static void die(const char *what, OM_uint32 major, OM_uint32 minor)
{
    OM_uint32 ignored, more = 0;
    gss_buffer_desc text;

    fprintf(stderr, "%s:", what);

    do {
        gss_display_status(&ignored, major, GSS_C_GSS_CODE, GSS_C_NO_OID, &more, &text);
        fprintf(stderr, " %.*s", (int)text.length, (char *)text.value);
    } while (more);

    do {
        gss_display_status(&ignored, minor, GSS_C_MECH_CODE, &krb5, &more, &text);
        fprintf(stderr, " %.*s", (int)text.length, (char *)text.value);
    } while (more);

    fprintf(stderr, "\n");
    exit(1);
}

static void put(const gss_buffer_desc *b)
{
    uint32_t n = htonl(b->length);

    if (fwrite(&n, 4, 1, stdout) != 1 || fwrite(b->value, 1, b->length, stdout) != b->length || fflush(stdout) != 0)
        exit(2);
}

static int more(gss_buffer_desc *b)
{
    uint32_t n;

    if (fread(&n, 4, 1, stdin) != 1)
        return 0;

    b->length = ntohl(n);
    b->value = malloc(b->length + 1);

    if (fread(b->value, 1, b->length, stdin) != b->length)
        exit(3);

    ((char *)b->value)[b->length] = 0;

    return 1;
}

static void get(gss_buffer_desc *b)
{
    if (!more(b))
        exit(3);
}

static void put_wrapped(gss_ctx_id_t ctx, char *message)
{
    gss_buffer_desc in = {strlen(message), message}, out;
    OM_uint32 minor, major = gss_wrap(&minor, ctx, 1, GSS_C_QOP_DEFAULT, &in, NULL, &out);

    if (GSS_ERROR(major))
        die("gss_wrap", major, minor);

    put(&out);
}

static char *get_wrapped(gss_ctx_id_t ctx)
{
    gss_buffer_desc in, out;
    OM_uint32 minor, major;
    int conf = 0;

    get(&in);
    major = gss_unwrap(&minor, ctx, &in, &out, &conf, NULL);

    // Anything but complete includes tokens that are old, duplicated or out of sequence.
    if (major != GSS_S_COMPLETE)
        die("gss_unwrap", major, minor);

    if (!conf) {
        fprintf(stderr, "the message is not confidential\n");
        exit(1);
    }

    return strndup(out.value, out.length);
}

// Returns whether there was a mode, which then lasted until the end of the input.
static int answer(gss_ctx_id_t ctx)
{
    gss_buffer_desc in, mic, out;
    OM_uint32 minor, major;
    int conf;

    while (strcmp(mode, "echo") == 0 && more(&in)) {
        major = gss_unwrap(&minor, ctx, &in, &out, &conf, NULL);
        if (major != GSS_S_COMPLETE)
            die("gss_unwrap", major, minor);

        major = gss_wrap(&minor, ctx, conf, GSS_C_QOP_DEFAULT, &out, NULL, &in);
        if (major != GSS_S_COMPLETE)
            die("gss_wrap", major, minor);

        put(&in);
    }

    while (strcmp(mode, "mic") == 0 && more(&in)) {
        get(&mic);

        major = gss_verify_mic(&minor, ctx, &in, &mic, NULL);
        if (major != GSS_S_COMPLETE)
            die("gss_verify_mic", major, minor);

        major = gss_get_mic(&minor, ctx, GSS_C_QOP_DEFAULT, &in, &out);
        if (major != GSS_S_COMPLETE)
            die("gss_get_mic", major, minor);

        put(&out);
    }

    return *mode != 0;
}

static void initiate(gss_OID mech, char *target, OM_uint32 flags)
{
    gss_buffer_desc in = GSS_C_EMPTY_BUFFER, out, name = {strlen(target), target};
    gss_ctx_id_t ctx = GSS_C_NO_CONTEXT;
    OM_uint32 major, minor;
    gss_name_t to;

    major = gss_import_name(&minor, &name, GSS_C_NT_HOSTBASED_SERVICE, &to);
    if (GSS_ERROR(major))
        die("gss_import_name", major, minor);

    for (;;) {
        major = gss_init_sec_context(&minor, GSS_C_NO_CREDENTIAL, &ctx, to, mech, flags, 0, binding,
                                     &in, NULL, &out, NULL, NULL);

        if (out.length > 0)
            put(&out);

        if (GSS_ERROR(major))
            die("gss_init_sec_context", major, minor);

        if (major == GSS_S_COMPLETE)
            break;

        get(&in);
    }

    if (answer(ctx))
        return;

    put_wrapped(ctx, "hello");
    fprintf(stderr, "%s\n", get_wrapped(ctx));
}

static void accept_context(void)
{
    gss_buffer_desc in, out, name;
    gss_ctx_id_t ctx = GSS_C_NO_CONTEXT;
    gss_cred_id_t delegated = GSS_C_NO_CREDENTIAL;
    OM_uint32 major, minor, flags;
    gss_name_t from;
    char reply[1024];

    do {
        get(&in);

        major = gss_accept_sec_context(&minor, &ctx, GSS_C_NO_CREDENTIAL, &in, binding, &from, NULL,
                                       &out, &flags, NULL, &delegated);

        if (out.length > 0)
            put(&out);

        if (GSS_ERROR(major))
            die("gss_accept_sec_context", major, minor);
    } while (major != GSS_S_COMPLETE);

    if (answer(ctx))
        return;

    major = gss_display_name(&minor, from, &name, NULL);
    if (GSS_ERROR(major))
        die("gss_display_name", major, minor);

    snprintf(reply, sizeof(reply), "%.*s|%s|%s", (int)name.length, (char *)name.value,
             flags & GSS_C_DELEG_FLAG && delegated != GSS_C_NO_CREDENTIAL ? "delegated" : "", get_wrapped(ctx));
    put_wrapped(ctx, reply);
}

int main(int argc, char **argv)
{
    OM_uint32 flags = GSS_C_MUTUAL_FLAG | GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG | GSS_C_REPLAY_FLAG | GSS_C_SEQUENCE_FLAG;
    int first = argc > 1 && strcmp(argv[1], "init") == 0 ? 4 : 2;

    for (int i = first; i < argc; i++) {
        if (strcmp(argv[i], "deleg") == 0) {
            flags |= GSS_C_DELEG_FLAG;
        } else if (strncmp(argv[i], "bind=", 5) == 0) {
            bindings.application_data.value = argv[i] + 5;
            bindings.application_data.length = strlen(argv[i] + 5);
            binding = &bindings;
        } else {
            mode = argv[i];
        }
    }

    if (argc >= 4 && first == 4)
        initiate(strcmp(argv[2], "spnego") == 0 ? &spnego : &krb5, argv[3], flags);
    else if (argc >= 2 && strcmp(argv[1], "accept") == 0)
        accept_context();
    else
        return 64;

    return 0;
}

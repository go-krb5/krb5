// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

/*
 * gssgen establishes a pair of GSS-API Kerberos contexts in one process with
 * MIT krb5, protects messages with them in every layout MIT krb5 produces,
 * and writes the tokens and the key that protects them as a JSON object, so
 * that the Go implementation can be checked against tokens from a real peer.
 *
 * Usage: gssgen [-m] [-d] service@host
 *
 *   -m  request mutual authentication, which makes the acceptor assert a
 *       subkey in its AP-REP.
 *   -d  request GSS_C_DCE_STYLE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>

static const char *messages[] = {
    "",
    "a",
    "sixteen octets!!",
    "a message of thirty three octets.",
};

static int first_token = 1;

static void
fail(const char *what, OM_uint32 major, OM_uint32 minor)
{
    OM_uint32 tmp, ctx = 0;
    gss_buffer_desc msg;

    fprintf(stderr, "%s: major 0x%x minor %u\n", what, major, minor);
    do {
        gss_display_status(&tmp, minor, GSS_C_MECH_CODE, GSS_C_NO_OID, &ctx,
                           &msg);
        fprintf(stderr, "  %.*s\n", (int)msg.length, (char *)msg.value);
        gss_release_buffer(&tmp, &msg);
    } while (ctx != 0);
    exit(1);
}

static void
check(const char *what, OM_uint32 major, OM_uint32 minor)
{
    if (GSS_ERROR(major))
        fail(what, major, minor);
}

static void
print_hex(const void *data, size_t len)
{
    const unsigned char *p = data;
    size_t i;

    putchar('"');
    for (i = 0; i < len; i++)
        printf("%02x", p[i]);
    putchar('"');
}

static void
emit(const char *sender, const char *kind, int conf, const char *message,
     const void *token, size_t len)
{
    printf("%s\n    {\"sender\": \"%s\", \"kind\": \"%s\", \"conf\": %s, "
           "\"message\": ", first_token ? "" : ",", sender, kind,
           conf ? "true" : "false");
    print_hex(message, strlen(message));
    printf(", \"token\": ");
    print_hex(token, len);
    printf("}");
    first_token = 0;
}

static void
establish(gss_name_t target, OM_uint32 flags, gss_ctx_id_t *ictx,
          gss_ctx_id_t *actx)
{
    OM_uint32 minor, imaj, amaj = GSS_S_CONTINUE_NEEDED;
    gss_buffer_desc itok = GSS_C_EMPTY_BUFFER, atok = GSS_C_EMPTY_BUFFER;

    *ictx = *actx = GSS_C_NO_CONTEXT;
    for (;;) {
        gss_release_buffer(&minor, &itok);
        imaj = gss_init_sec_context(&minor, GSS_C_NO_CREDENTIAL, ictx, target,
                                    (gss_OID)gss_mech_krb5, flags,
                                    GSS_C_INDEFINITE,
                                    GSS_C_NO_CHANNEL_BINDINGS, &atok, NULL,
                                    &itok, NULL, NULL);
        check("gss_init_sec_context", imaj, minor);
        if (amaj == GSS_S_COMPLETE)
            break;
        gss_release_buffer(&minor, &atok);
        amaj = gss_accept_sec_context(&minor, actx, GSS_C_NO_CREDENTIAL, &itok,
                                      GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL,
                                      &atok, NULL, NULL, NULL);
        check("gss_accept_sec_context", amaj, minor);
        if (imaj == GSS_S_COMPLETE)
            break;
    }
    if (imaj != GSS_S_COMPLETE || amaj != GSS_S_COMPLETE)
        fail("context establishment did not complete", imaj, amaj);
    gss_release_buffer(&minor, &itok);
    gss_release_buffer(&minor, &atok);
}

static void
wrap(gss_ctx_id_t ctx, const char *sender, int conf, const char *message)
{
    OM_uint32 major, minor;
    gss_buffer_desc in, out;
    int oconf;

    in.value = (void *)message;
    in.length = strlen(message);
    major = gss_wrap(&minor, ctx, conf, GSS_C_QOP_DEFAULT, &in, &oconf, &out);
    check("gss_wrap", major, minor);
    emit(sender, "wrap", conf, message, out.value, out.length);
    gss_release_buffer(&minor, &out);
}

/*
 * A HEADER buffer and no TRAILER buffer has gss_wrap_iov rotate the trailer
 * into the header, which is the layout of a token whose header travels apart
 * from the protected data.  The token is the header followed by the data.
 */
static void
wrap_iov(gss_ctx_id_t ctx, const char *sender, int conf, const char *message)
{
    OM_uint32 major, minor;
    gss_iov_buffer_desc iov[2];
    size_t len = strlen(message);
    unsigned char *data, *token;
    int oconf;

    data = malloc(len + 1);
    memcpy(data, message, len);
    iov[0].type = GSS_IOV_BUFFER_TYPE_HEADER | GSS_IOV_BUFFER_FLAG_ALLOCATE;
    iov[0].buffer.value = NULL;
    iov[0].buffer.length = 0;
    iov[1].type = GSS_IOV_BUFFER_TYPE_DATA;
    iov[1].buffer.value = data;
    iov[1].buffer.length = len;
    major = gss_wrap_iov(&minor, ctx, conf, GSS_C_QOP_DEFAULT, &oconf, iov, 2);
    check("gss_wrap_iov", major, minor);

    token = malloc(iov[0].buffer.length + len + 1);
    memcpy(token, iov[0].buffer.value, iov[0].buffer.length);
    memcpy(token + iov[0].buffer.length, data, len);
    emit(sender, "wrap_iov", conf, message, token, iov[0].buffer.length + len);
    gss_release_iov_buffer(&minor, iov, 2);
    free(token);
    free(data);
}

static void
mic(gss_ctx_id_t ctx, const char *sender, const char *message)
{
    OM_uint32 major, minor;
    gss_buffer_desc in, out;

    in.value = (void *)message;
    in.length = strlen(message);
    major = gss_get_mic(&minor, ctx, GSS_C_QOP_DEFAULT, &in, &out);
    check("gss_get_mic", major, minor);
    emit(sender, "mic", 0, message, out.value, out.length);
    gss_release_buffer(&minor, &out);
}

static void
protect(gss_ctx_id_t ctx, const char *sender, int cfx)
{
    size_t i;
    int conf;

    for (i = 0; i < sizeof(messages) / sizeof(*messages); i++) {
        for (conf = 0; conf <= 1; conf++) {
            wrap(ctx, sender, conf, messages[i]);
            if (cfx)
                wrap_iov(ctx, sender, conf, messages[i]);
        }
        mic(ctx, sender, messages[i]);
    }
}

static void
print_key(const char *name, gss_krb5_lucid_key_t *key)
{
    printf("  \"%s\": {\"type\": %u, \"value\": ", name, key->type);
    print_hex(key->data, key->length);
    printf("},\n");
}

int
main(int argc, char *argv[])
{
    OM_uint32 major, minor, flags = 0, ctx_flags;
    gss_buffer_desc namebuf;
    gss_name_t target;
    gss_ctx_id_t ictx, actx;
    gss_krb5_lucid_context_v1_t *lucid;
    void *lptr;
    int mutual = 0, dce = 0, cfx;

    for (argv++; *argv != NULL && **argv == '-'; argv++) {
        if (strcmp(*argv, "-m") == 0)
            mutual = 1;
        else if (strcmp(*argv, "-d") == 0)
            dce = 1;
        else
            break;
    }
    if (*argv == NULL || argv[1] != NULL) {
        fprintf(stderr, "usage: gssgen [-m] [-d] service@host\n");
        return 2;
    }
    if (mutual)
        flags |= GSS_C_MUTUAL_FLAG;
    if (dce)
        flags |= GSS_C_DCE_STYLE | GSS_C_MUTUAL_FLAG;
    flags |= GSS_C_INTEG_FLAG | GSS_C_CONF_FLAG;

    namebuf.value = *argv;
    namebuf.length = strlen(*argv);
    major = gss_import_name(&minor, &namebuf, GSS_C_NT_HOSTBASED_SERVICE,
                            &target);
    check("gss_import_name", major, minor);

    establish(target, flags, &ictx, &actx);

    major = gss_inquire_context(&minor, ictx, NULL, NULL, NULL, NULL,
                                &ctx_flags, NULL, NULL);
    check("gss_inquire_context", major, minor);

    /* The protocol is only known from the lucid context, which exporting a
     * context destroys, so a copy is taken first to learn it. */
    {
        gss_ctx_id_t probe_i, probe_a;

        establish(target, flags, &probe_i, &probe_a);
        major = gss_krb5_export_lucid_sec_context(&minor, &probe_i, 1, &lptr);
        check("gss_krb5_export_lucid_sec_context", major, minor);
        cfx = ((gss_krb5_lucid_context_v1_t *)lptr)->protocol == 1;
        gss_krb5_free_lucid_sec_context(&minor, lptr);
        gss_delete_sec_context(&minor, &probe_a, NULL);
    }

    printf("{\n  \"mutual\": %s,\n  \"dce\": %s,\n  \"tokens\": [",
           mutual ? "true" : "false", dce ? "true" : "false");
    protect(ictx, "initiator", cfx);
    protect(actx, "acceptor", cfx);
    printf("\n  ],\n");

    major = gss_krb5_export_lucid_sec_context(&minor, &ictx, 1, &lptr);
    check("gss_krb5_export_lucid_sec_context", major, minor);
    lucid = lptr;

    /* The tokens above were chosen by the probe's protocol, so a context that
     * negotiated another one would leave the fixture without the tokens its
     * protocol calls for. */
    if ((lucid->protocol == 1) != cfx) {
        fprintf(stderr, "gssgen: the probe context used protocol %d but the "
                "context used %u\n", cfx, lucid->protocol);
        exit(1);
    }

    printf("  \"protocol\": %u,\n", lucid->protocol);
    if (lucid->protocol == 1) {
        print_key("ctx_key", &lucid->cfx_kd.ctx_key);
        if (lucid->cfx_kd.have_acceptor_subkey)
            print_key("acceptor_subkey", &lucid->cfx_kd.acceptor_subkey);
    } else {
        print_key("ctx_key", &lucid->rfc1964_kd.ctx_key);
    }
    printf("  \"have_acceptor_subkey\": %s,\n",
           lucid->protocol == 1 && lucid->cfx_kd.have_acceptor_subkey ?
           "true" : "false");
    printf("  \"dce_flag_granted\": %s\n}\n",
           (ctx_flags & GSS_C_DCE_STYLE) ? "true" : "false");

    gss_krb5_free_lucid_sec_context(&minor, lptr);
    gss_delete_sec_context(&minor, &actx, NULL);
    gss_release_name(&minor, &target);
    return 0;
}

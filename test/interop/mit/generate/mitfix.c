// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

/*
 * mitfix records what MIT krb5 makes of its inputs, as JSON, for the fixtures
 * the Go implementation is tested against.
 *
 *   mitfix profile host...   the configuration named by KRB5_CONFIG
 *   mitfix deltat            durations read from stdin, each terminated by a
 *                            NUL so that they may contain newlines
 *   mitfix princ             principal names read one per line from stdin
 *   mitfix s2k               string-to-key cases read from stdin as
 *                            enctype TAB password TAB salt TAB params-hex
 *   mitfix ccache FILE       the credentials in a credential cache
 *   mitfix keytab FILE       the entries in a keytab
 *   mitfix ctx service@host  GSS-API and SPNEGO context establishment tokens
 *   mitfix msgs              KRB-PRIV, KRB-SAFE and KRB-CRED messages, using
 *                            the default credential cache for KRB-CRED
 *   mitfix crypto            encryption, checksum and pseudo-random function
 *                            results for each encryption type
 *   mitfix kdc CLIENT PASSWORD SERVICE
 *                            the messages exchanged with the KDC to get an
 *                            initial ticket and then a service ticket
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <krb5.h>
#include <profile.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>

/* Exported by libkrb5 but not declared in its public header. */
krb5_error_code krb5_get_default_in_tkt_ktypes(krb5_context, krb5_enctype **);
krb5_error_code krb5_get_tgs_ktypes(krb5_context, krb5_const_principal,
                                    krb5_enctype **);

static krb5_context ctx;
static int first;

static krb5_data
make_data(void *data, unsigned int len)
{
    krb5_data d;

    d.magic = KV5M_DATA;
    d.data = data;
    d.length = len;
    return d;
}

static void
die(const char *what, krb5_error_code code)
{
    const char *msg = krb5_get_error_message(ctx, code);

    fprintf(stderr, "%s: %s\n", what, msg);
    exit(1);
}

static void
strn(const char *s, size_t len)
{
    const unsigned char *p = (const unsigned char *)s;
    size_t i;

    if (s == NULL) {
        fputs("null", stdout);
        return;
    }
    putchar('"');
    for (i = 0; i < len; i++) {
        if (p[i] == '"' || p[i] == '\\')
            printf("\\%c", p[i]);
        else if (p[i] < 0x20)
            printf("\\u%04x", p[i]);
        else
            putchar(p[i]);
    }
    putchar('"');
}

static void
str(const char *s)
{
    strn(s, s == NULL ? 0 : strlen(s));
}

static void
hex(const void *data, size_t len)
{
    const unsigned char *p = data;
    size_t i;

    putchar('"');
    for (i = 0; i < len; i++)
        printf("%02x", p[i]);
    putchar('"');
}

static void
sep(void)
{
    if (!first)
        putchar(',');
    first = 0;
}

static char *
readline(char *buf, size_t len)
{
    size_t n;

    if (fgets(buf, len, stdin) == NULL)
        return NULL;
    n = strlen(buf);
    if (n > 0 && buf[n - 1] == '\n')
        buf[n - 1] = '\0';
    return buf;
}

static void
principal(krb5_principal p)
{
    char *name = NULL;
    krb5_int32 i;

    printf("{\"type\": %d, \"realm\": ", p->type);
    strn(p->realm.length ? p->realm.data : "", p->realm.length);
    printf(", \"components\": [");
    for (i = 0; i < p->length; i++) {
        if (i > 0)
            putchar(',');
        strn(p->data[i].length ? p->data[i].data : "", p->data[i].length);
    }
    printf("], \"unparsed\": ");
    if (krb5_unparse_name(ctx, p, &name) == 0)
        str(name);
    else
        str(NULL);
    krb5_free_unparsed_name(ctx, name);
    putchar('}');
}

static void
enctypes(const char *name, krb5_error_code code, krb5_enctype *list)
{
    int i;

    printf(", \"%s\": ", name);
    if (code) {
        str(krb5_get_error_message(ctx, code));
        return;
    }
    putchar('[');
    for (i = 0; list[i]; i++)
        printf("%s%d", i ? "," : "", list[i]);
    putchar(']');
    krb5_free_enctypes(ctx, list);
}

static const char *const libdefaults[] = {
    "allow_weak_crypto", "canonicalize", "ccache_type", "clockskew",
    "default_ccache_name", "default_client_keytab_name",
    "default_keytab_name", "default_realm", "default_tgs_enctypes",
    "default_tkt_enctypes", "dns_canonicalize_hostname", "dns_fallback",
    "dns_lookup_kdc", "dns_lookup_realm", "extra_addresses", "forwardable",
    "ignore_acceptor_hostname", "k5login_authoritative", "k5login_directory",
    "kdc_default_options", "kdc_timesync", "noaddresses",
    "permitted_enctypes", "preferred_preauth_types", "proxiable", "rdns",
    "realm_try_domains", "renew_lifetime", "ticket_lifetime",
    "udp_preference_limit", "verify_ap_req_nofail", NULL
};

static const char *const booleans[] = {
    "allow_weak_crypto", "canonicalize", "forwardable",
    "ignore_acceptor_hostname", "k5login_authoritative", "noaddresses",
    "proxiable", "rdns", "verify_ap_req_nofail", NULL
};

static const char *const integers[] = {
    "ccache_type", "clockskew", "kdc_default_options", "kdc_timesync",
    "realm_try_domains", "udp_preference_limit", NULL
};

static const char *const realm_keys[] = {
    "admin_server", "default_domain", "kdc", "kpasswd_server", "master_kdc",
    "primary_kdc", NULL
};

static void
values(profile_t prof, const char **names)
{
    char **vals = NULL;
    int i;

    putchar('[');
    if (profile_get_values(prof, names, &vals) == 0) {
        for (i = 0; vals[i]; i++) {
            if (i > 0)
                putchar(',');
            str(vals[i]);
        }
        profile_free_list(vals);
    }
    putchar(']');
}

static int
cmd_profile(char **hosts)
{
    krb5_error_code code;
    profile_t prof;
    const char *names[4];
    char *s = NULL, **realms = NULL;
    krb5_enctype *list;
    krb5_keytab kt;
    char ktname[1024];
    int i, j, v;

    code = krb5_init_context(&ctx);
    if (code) {
        printf("{\"init_error\": ");
        str(krb5_get_error_message(NULL, code));
        printf("}\n");
        return 0;
    }
    krb5_get_profile(ctx, &prof);

    printf("{\"init_error\": null, \"default_realm\": ");
    if (krb5_get_default_realm(ctx, &s) == 0)
        str(s);
    else
        str(NULL);
    krb5_free_default_realm(ctx, s);

    code = krb5_get_permitted_enctypes(ctx, &list);
    enctypes("permitted", code, list);
    code = krb5_get_default_in_tkt_ktypes(ctx, &list);
    enctypes("tkt", code, list);
    code = krb5_get_tgs_ktypes(ctx, NULL, &list);
    enctypes("tgs", code, list);

    printf(", \"ccache_name\": ");
    str(krb5_cc_default_name(ctx));
    printf(", \"keytab_name\": ");
    if (krb5_kt_default_name(ctx, ktname, sizeof(ktname)) == 0)
        str(ktname);
    else
        str(NULL);
    printf(", \"client_keytab_name\": ");
    if (krb5_kt_client_default(ctx, &kt) == 0 &&
        krb5_kt_get_name(ctx, kt, ktname, sizeof(ktname)) == 0)
        str(ktname);
    else
        str(NULL);

    printf(", \"libdefaults\": {");
    names[0] = "libdefaults";
    names[2] = NULL;
    for (i = 0; libdefaults[i]; i++) {
        names[1] = libdefaults[i];
        printf("%s\"%s\": ", i ? ", " : "", libdefaults[i]);
        values(prof, names);
    }

    printf("}, \"booleans\": {");
    for (i = 0; booleans[i]; i++) {
        code = profile_get_boolean(prof, "libdefaults", booleans[i], NULL, 2,
                                   &v);
        printf("%s\"%s\": %s", i ? ", " : "", booleans[i],
               code ? "\"error\"" : v == 2 ? "null" : v ? "true" : "false");
    }

    printf("}, \"integers\": {");
    for (i = 0; integers[i]; i++) {
        code = profile_get_integer(prof, "libdefaults", integers[i], NULL,
                                   -999999, &v);
        printf("%s\"%s\": ", i ? ", " : "", integers[i]);
        if (code)
            printf("\"error\"");
        else if (v == -999999)
            printf("null");
        else
            printf("%d", v);
    }

    printf("}, \"realms\": {");
    names[0] = "realms";
    names[1] = NULL;
    if (profile_get_subsection_names(prof, names, &realms) == 0) {
        for (i = 0; realms[i]; i++) {
            printf("%s", i ? ", " : "");
            str(realms[i]);
            printf(": {");
            names[1] = realms[i];
            names[3] = NULL;
            for (j = 0; realm_keys[j]; j++) {
                names[2] = realm_keys[j];
                printf("%s\"%s\": ", j ? ", " : "", realm_keys[j]);
                values(prof, names);
            }
            putchar('}');
        }
        profile_free_list(realms);
    }

    printf("}, \"host_realms\": {");
    for (i = 0; hosts[i]; i++) {
        printf("%s", i ? ", " : "");
        str(hosts[i]);
        printf(": ");
        if (krb5_get_host_realm(ctx, hosts[i], &realms) == 0) {
            str(realms[0]);
            krb5_free_host_realm(ctx, realms);
        } else {
            str(NULL);
        }
    }
    printf("}}\n");
    return 0;
}

static int
cmd_deltat(void)
{
    char *buf = NULL;
    size_t cap = 0;
    krb5_deltat d;

    first = 1;
    putchar('[');
    while (getdelim(&buf, &cap, '\0', stdin) > 0) {
        sep();
        printf("\n {\"in\": ");
        str(buf);
        if (krb5_string_to_deltat(buf, &d) == 0)
            printf(", \"ok\": true, \"seconds\": %d}", d);
        else
            printf(", \"ok\": false}");
    }
    free(buf);
    printf("\n]\n");
    return 0;
}

static const struct {
    const char *name;
    int flags;
} parse_flags[] = {
    { "default", 0 },
    { "no_realm", KRB5_PRINCIPAL_PARSE_NO_REALM },
    { "require_realm", KRB5_PRINCIPAL_PARSE_REQUIRE_REALM },
    { "enterprise", KRB5_PRINCIPAL_PARSE_ENTERPRISE },
};

static int
cmd_princ(void)
{
    char buf[4096];
    krb5_principal p;
    krb5_error_code code;
    size_t i;

    first = 1;
    putchar('[');
    while (readline(buf, sizeof(buf))) {
        sep();
        printf("\n {\"in\": ");
        str(buf);
        for (i = 0; i < sizeof(parse_flags) / sizeof(*parse_flags); i++) {
            printf(", \"%s\": ", parse_flags[i].name);
            krb5_clear_error_message(ctx);
            code = krb5_parse_name_flags(ctx, buf, parse_flags[i].flags, &p);
            if (code) {
                printf("{\"code\": %ld, \"error\": ", (long)code);
                str(krb5_get_error_message(ctx, code));
                putchar('}');
                continue;
            }
            principal(p);
            krb5_free_principal(ctx, p);
        }
        putchar('}');
    }
    printf("\n]\n");
    return 0;
}

static char *
field(char **p)
{
    char *s = *p, *t = strchr(s, '\t');

    if (t != NULL) {
        *t = '\0';
        *p = t + 1;
    } else {
        *p = s + strlen(s);
    }
    return s;
}

static int
cmd_s2k(void)
{
    char buf[4096], *p, *et, *pw, *salt, *params;
    krb5_data pwd, sd, pd;
    krb5_keyblock key;
    krb5_error_code code;
    unsigned char pbuf[64];
    size_t i;

    first = 1;
    putchar('[');
    while (readline(buf, sizeof(buf))) {
        p = buf;
        et = field(&p);
        pw = field(&p);
        salt = field(&p);
        params = field(&p);
        pwd = make_data(pw, strlen(pw));
        sd = make_data(salt, strlen(salt));
        for (i = 0; i * 2 < strlen(params) && i < sizeof(pbuf); i++)
            sscanf(params + i * 2, "%2hhx", &pbuf[i]);
        pd = make_data(pbuf, i);
        sep();
        printf("\n {\"enctype\": %s, \"password\": ", et);
        str(pw);
        printf(", \"salt\": ");
        str(salt);
        printf(", \"params\": ");
        str(params);
        code = krb5_c_string_to_key_with_params(ctx, atoi(et), &pwd, &sd,
                                                *params ? &pd : NULL, &key);
        if (code) {
            printf(", \"error\": ");
            str(krb5_get_error_message(ctx, code));
        } else {
            printf(", \"key\": ");
            hex(key.contents, key.length);
            krb5_free_keyblock_contents(ctx, &key);
        }
        putchar('}');
    }
    printf("\n]\n");
    return 0;
}

static void
addresses(krb5_address **addrs)
{
    int i;

    putchar('[');
    for (i = 0; addrs != NULL && addrs[i]; i++) {
        printf("%s{\"type\": %d, \"value\": ", i ? "," : "",
               addrs[i]->addrtype);
        hex(addrs[i]->contents, addrs[i]->length);
        putchar('}');
    }
    putchar(']');
}

static int
cmd_ccache(const char *name)
{
    krb5_ccache cc;
    krb5_cc_cursor cur;
    krb5_creds creds;
    krb5_principal client;
    krb5_error_code code;
    int i;

    code = krb5_cc_resolve(ctx, name, &cc);
    if (code)
        die("krb5_cc_resolve", code);
    code = krb5_cc_get_principal(ctx, cc, &client);
    if (code)
        die("krb5_cc_get_principal", code);
    printf("{\"principal\": ");
    principal(client);
    printf(", \"credentials\": [");
    code = krb5_cc_start_seq_get(ctx, cc, &cur);
    if (code)
        die("krb5_cc_start_seq_get", code);
    first = 1;
    while ((code = krb5_cc_next_cred(ctx, cc, &cur, &creds)) == 0) {
        sep();
        printf("\n {\"client\": ");
        principal(creds.client);
        printf(", \"server\": ");
        principal(creds.server);
        printf(", \"key_type\": %d, \"key\": ", creds.keyblock.enctype);
        hex(creds.keyblock.contents, creds.keyblock.length);
        printf(", \"authtime\": %u, \"starttime\": %u, \"endtime\": %u, "
               "\"renew_till\": %u, \"is_skey\": %s, \"flags\": %u",
               (unsigned)creds.times.authtime,
               (unsigned)creds.times.starttime,
               (unsigned)creds.times.endtime,
               (unsigned)creds.times.renew_till,
               creds.is_skey ? "true" : "false", creds.ticket_flags);
        printf(", \"addresses\": ");
        addresses(creds.addresses);
        printf(", \"authdata\": [");
        for (i = 0; creds.authdata != NULL && creds.authdata[i]; i++) {
            printf("%s{\"type\": %d, \"value\": ", i ? "," : "",
                   creds.authdata[i]->ad_type);
            hex(creds.authdata[i]->contents, creds.authdata[i]->length);
            putchar('}');
        }
        printf("], \"ticket\": ");
        hex(creds.ticket.data, creds.ticket.length);
        printf(", \"second_ticket\": ");
        hex(creds.second_ticket.data, creds.second_ticket.length);
        putchar('}');
        krb5_free_cred_contents(ctx, &creds);
    }
    if (code != KRB5_CC_END)
        die("krb5_cc_next_cred", code);
    krb5_cc_end_seq_get(ctx, cc, &cur);
    printf("\n]}\n");
    return 0;
}

static int
cmd_keytab(const char *name)
{
    krb5_keytab kt;
    krb5_kt_cursor cur;
    krb5_keytab_entry e;
    krb5_error_code code;

    code = krb5_kt_resolve(ctx, name, &kt);
    if (code)
        die("krb5_kt_resolve", code);
    code = krb5_kt_start_seq_get(ctx, kt, &cur);
    if (code)
        die("krb5_kt_start_seq_get", code);
    first = 1;
    putchar('[');
    while ((code = krb5_kt_next_entry(ctx, kt, &e, &cur)) == 0) {
        sep();
        printf("\n {\"principal\": ");
        principal(e.principal);
        printf(", \"kvno\": %u, \"timestamp\": %u, \"key_type\": %d, "
               "\"key\": ", e.vno, (unsigned)e.timestamp, e.key.enctype);
        hex(e.key.contents, e.key.length);
        putchar('}');
        krb5_free_keytab_entry_contents(ctx, &e);
    }
    if (code != KRB5_KT_END)
        die("krb5_kt_next_entry", code);
    krb5_kt_end_seq_get(ctx, kt, &cur);
    printf("\n]\n");
    return 0;
}

static gss_OID_desc spnego_oid = { 6, "\x2b\x06\x01\x05\x05\x02" };

static const struct {
    const char *name;
    OM_uint32 flags;
    int spnego;
    int bindings;
} ctx_cases[] = {
    { "krb5", 0, 0, 0 },
    { "krb5-mutual", GSS_C_MUTUAL_FLAG, 0, 0 },
    { "krb5-integ-conf", GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG |
      GSS_C_CONF_FLAG | GSS_C_SEQUENCE_FLAG | GSS_C_REPLAY_FLAG, 0, 0 },
    { "krb5-delegation", GSS_C_MUTUAL_FLAG | GSS_C_DELEG_FLAG, 0, 0 },
    { "krb5-bindings", GSS_C_MUTUAL_FLAG, 0, 1 },
    { "spnego", 0, 1, 0 },
    { "spnego-mutual", GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG |
      GSS_C_CONF_FLAG, 1, 0 },
};

static const char bindings_data[] = "tls-server-end-point:test";

static void
gss_check(const char *what, OM_uint32 major, OM_uint32 minor)
{
    OM_uint32 tmp, mctx = 0;
    gss_buffer_desc msg;

    if (!GSS_ERROR(major))
        return;
    fprintf(stderr, "%s: major 0x%x\n", what, major);
    do {
        gss_display_status(&tmp, minor, GSS_C_MECH_CODE, GSS_C_NO_OID, &mctx,
                           &msg);
        fprintf(stderr, "  %.*s\n", (int)msg.length, (char *)msg.value);
        gss_release_buffer(&tmp, &msg);
    } while (mctx != 0);
    exit(1);
}

static int
cmd_ctx(const char *service)
{
    OM_uint32 major, minor, imaj, amaj, aflags;
    gss_buffer_desc namebuf, itok, atok;
    gss_name_t target, src;
    gss_ctx_id_t ictx, actx;
    gss_cred_id_t deleg;
    struct gss_channel_bindings_struct cb;
    gss_channel_bindings_t cbp;
    gss_buffer_desc srcname;
    size_t i;
    int leg;

    namebuf.value = (void *)service;
    namebuf.length = strlen(service);
    major = gss_import_name(&minor, &namebuf, GSS_C_NT_HOSTBASED_SERVICE,
                            &target);
    gss_check("gss_import_name", major, minor);

    memset(&cb, 0, sizeof(cb));
    cb.application_data.value = (void *)bindings_data;
    cb.application_data.length = strlen(bindings_data);

    first = 1;
    putchar('[');
    for (i = 0; i < sizeof(ctx_cases) / sizeof(*ctx_cases); i++) {
        cbp = ctx_cases[i].bindings ? &cb : GSS_C_NO_CHANNEL_BINDINGS;
        ictx = actx = GSS_C_NO_CONTEXT;
        deleg = GSS_C_NO_CREDENTIAL;
        itok.length = atok.length = 0;
        itok.value = atok.value = NULL;
        imaj = amaj = GSS_S_CONTINUE_NEEDED;
        sep();
        printf("\n {\"name\": \"%s\", \"flags\": %u, \"spnego\": %s, "
               "\"bindings\": ", ctx_cases[i].name, ctx_cases[i].flags,
               ctx_cases[i].spnego ? "true" : "false");
        if (ctx_cases[i].bindings)
            hex(bindings_data, strlen(bindings_data));
        else
            str(NULL);
        printf(", \"legs\": [");
        for (leg = 0;; leg++) {
            imaj = gss_init_sec_context(&minor, GSS_C_NO_CREDENTIAL, &ictx,
                                        target,
                                        ctx_cases[i].spnego ? &spnego_oid :
                                        (gss_OID)gss_mech_krb5,
                                        ctx_cases[i].flags, GSS_C_INDEFINITE,
                                        cbp, &atok, NULL, &itok, NULL, NULL);
            gss_check("gss_init_sec_context", imaj, minor);
            gss_release_buffer(&minor, &atok);
            if (itok.length > 0) {
                printf("%s{\"from\": \"initiator\", \"token\": ",
                       leg ? "," : "");
                hex(itok.value, itok.length);
                putchar('}');
            }
            if (amaj == GSS_S_COMPLETE || itok.length == 0)
                break;
            amaj = gss_accept_sec_context(&minor, &actx, GSS_C_NO_CREDENTIAL,
                                          &itok, cbp, &src, NULL, &atok,
                                          &aflags, NULL, &deleg);
            gss_check("gss_accept_sec_context", amaj, minor);
            gss_release_buffer(&minor, &itok);
            if (atok.length > 0) {
                printf(",{\"from\": \"acceptor\", \"token\": ");
                hex(atok.value, atok.length);
                putchar('}');
            }
            if (imaj == GSS_S_COMPLETE)
                break;
        }
        gss_display_name(&minor, src, &srcname, NULL);
        printf("], \"client\": \"%.*s\", \"acceptor_flags\": %u, "
               "\"delegated\": %s}", (int)srcname.length,
               (char *)srcname.value, aflags,
               deleg != GSS_C_NO_CREDENTIAL ? "true" : "false");
        gss_release_buffer(&minor, &srcname);
        gss_release_name(&minor, &src);
        gss_release_cred(&minor, &deleg);
        gss_delete_sec_context(&minor, &ictx, NULL);
        gss_delete_sec_context(&minor, &actx, NULL);
    }
    printf("\n]\n");
    gss_release_name(&minor, &target);
    return 0;
}

static void
auth_con(krb5_auth_context *ac, krb5_keyblock *key, krb5_int32 flags)
{
    static krb5_octet local[] = { 127, 0, 0, 1 }, remote[] = { 127, 0, 0, 2 };
    static krb5_address laddr = { KV5M_ADDRESS, ADDRTYPE_INET, 4, local };
    static krb5_address raddr = { KV5M_ADDRESS, ADDRTYPE_INET, 4, remote };
    krb5_error_code code;

    code = krb5_auth_con_init(ctx, ac);
    if (code)
        die("krb5_auth_con_init", code);
    krb5_auth_con_setflags(ctx, *ac, flags);
    krb5_auth_con_setaddrs(ctx, *ac, &laddr, &raddr);
    krb5_auth_con_setsendsubkey(ctx, *ac, key);
    krb5_auth_con_setrecvsubkey(ctx, *ac, key);
    krb5_auth_con_setuseruserkey(ctx, *ac, key);
}

static int
cmd_msgs(void)
{
    static const char *const payloads[] = { "", "a", "a KRB-PRIV payload" };
    static const struct {
        const char *name;
        krb5_int32 flags;
    } modes[] = {
        { "time", KRB5_AUTH_CONTEXT_DO_TIME },
        { "sequence", KRB5_AUTH_CONTEXT_DO_SEQUENCE },
    };
    krb5_keyblock *key;
    krb5_auth_context ac;
    krb5_data in, out, *cred;
    krb5_replay_data rd;
    krb5_ccache cc;
    krb5_principal client;
    krb5_creds mcreds, creds;
    krb5_error_code code;
    krb5_enctype et;
    size_t m, p;
    int kind;

    first = 1;
    printf("{\"keys\": [");
    for (et = ENCTYPE_AES128_CTS_HMAC_SHA1_96;
         et <= ENCTYPE_AES256_CTS_HMAC_SHA384_192; et++) {
        key = malloc(sizeof(*key));
        code = krb5_c_make_random_key(ctx, et, key);
        if (code)
            die("krb5_c_make_random_key", code);
        sep();
        printf("\n {\"key_type\": %d, \"key\": ", et);
        hex(key->contents, key->length);
        printf(", \"messages\": [");
        for (kind = 0; kind < 2; kind++) {
            for (m = 0; m < 2; m++) {
                for (p = 0; p < 3; p++) {
                    auth_con(&ac, key, modes[m].flags);
                    in = make_data((void *)payloads[p], strlen(payloads[p]));
                    memset(&rd, 0, sizeof(rd));
                    code = kind ? krb5_mk_safe(ctx, ac, &in, &out, &rd) :
                        krb5_mk_priv(ctx, ac, &in, &out, &rd);
                    if (code)
                        die(kind ? "krb5_mk_safe" : "krb5_mk_priv", code);
                    printf("%s{\"kind\": \"%s\", \"mode\": \"%s\", "
                           "\"payload\": ", kind || m || p ? "," : "",
                           kind ? "safe" : "priv", modes[m].name);
                    str(payloads[p]);
                    printf(", \"message\": ");
                    hex(out.data, out.length);
                    putchar('}');
                    krb5_free_data_contents(ctx, &out);
                    krb5_auth_con_free(ctx, ac);
                }
            }
        }
        printf("]");

        code = krb5_cc_default(ctx, &cc);
        if (code)
            die("krb5_cc_default", code);
        code = krb5_cc_get_principal(ctx, cc, &client);
        if (code)
            die("krb5_cc_get_principal", code);
        memset(&mcreds, 0, sizeof(mcreds));
        mcreds.client = client;
        code = krb5_build_principal_ext(ctx, &mcreds.server,
                                        client->realm.length,
                                        client->realm.data, 6, "krbtgt",
                                        client->realm.length,
                                        client->realm.data, 0);
        if (code)
            die("krb5_build_principal_ext", code);
        code = krb5_cc_retrieve_cred(ctx, cc, 0, &mcreds, &creds);
        if (code)
            die("krb5_cc_retrieve_cred", code);
        auth_con(&ac, key, KRB5_AUTH_CONTEXT_DO_TIME);
        code = krb5_mk_1cred(ctx, ac, &creds, &cred, &rd);
        if (code)
            die("krb5_mk_1cred", code);
        printf(", \"cred\": {\"message\": ");
        hex(cred->data, cred->length);
        printf(", \"ticket\": ");
        hex(creds.ticket.data, creds.ticket.length);
        printf(", \"session_key_type\": %d, \"session_key\": ",
               creds.keyblock.enctype);
        hex(creds.keyblock.contents, creds.keyblock.length);
        printf(", \"client\": ");
        principal(creds.client);
        printf(", \"server\": ");
        principal(creds.server);
        printf(", \"flags\": %u}}", creds.ticket_flags);
        krb5_free_data(ctx, cred);
        krb5_free_cred_contents(ctx, &creds);
        krb5_free_principal(ctx, mcreds.server);
        krb5_free_principal(ctx, client);
        krb5_auth_con_free(ctx, ac);
        krb5_cc_close(ctx, cc);
        krb5_free_keyblock(ctx, key);
    }
    printf("\n]}\n");
    return 0;
}

static void
crypto_cipher(krb5_keyblock *key, krb5_keyusage usage, size_t len)
{
    unsigned char plain[256];
    krb5_data in = make_data(plain, len);
    krb5_enc_data enc;
    krb5_checksum sum;
    krb5_error_code code;
    size_t i, enclen;

    for (i = 0; i < len; i++)
        plain[i] = (unsigned char)i;
    code = krb5_c_encrypt_length(ctx, key->enctype, len, &enclen);
    if (code)
        die("krb5_c_encrypt_length", code);
    memset(&enc, 0, sizeof(enc));
    enc.ciphertext = make_data(malloc(enclen), enclen);
    code = krb5_c_encrypt(ctx, key, usage, NULL, &in, &enc);
    if (code)
        die("krb5_c_encrypt", code);
    code = krb5_c_make_checksum(ctx, 0, key, usage, &in, &sum);
    if (code)
        die("krb5_c_make_checksum", code);
    printf("\n   {\"usage\": %d, \"plain\": ", usage);
    hex(plain, len);
    printf(", \"cipher\": ");
    hex(enc.ciphertext.data, enc.ciphertext.length);
    printf(", \"checksum_type\": %d, \"checksum\": ", sum.checksum_type);
    hex(sum.contents, sum.length);
    putchar('}');
    krb5_free_checksum_contents(ctx, &sum);
    free(enc.ciphertext.data);
}

static int
cmd_crypto(void)
{
    static const krb5_enctype types[] = {
        ENCTYPE_DES3_CBC_SHA1, ENCTYPE_AES128_CTS_HMAC_SHA1_96,
        ENCTYPE_AES256_CTS_HMAC_SHA1_96, ENCTYPE_AES128_CTS_HMAC_SHA256_128,
        ENCTYPE_AES256_CTS_HMAC_SHA384_192, ENCTYPE_ARCFOUR_HMAC,
        ENCTYPE_CAMELLIA128_CTS_CMAC, ENCTYPE_CAMELLIA256_CTS_CMAC,
    };
    static const size_t lens[] = { 0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 100 };
    static const char *const seeds[] = { "", "a", "0123456789abcdef", "prf input" };
    krb5_keyblock key, key2, *cf2;
    krb5_error_code code;
    krb5_keyusage usage;
    krb5_data in, out;
    size_t t, i, len;

    printf("{\"enctypes\": [");
    for (t = 0; t < sizeof(types) / sizeof(*types); t++) {
        code = krb5_c_make_random_key(ctx, types[t], &key);
        if (code)
            die("krb5_c_make_random_key", code);
        code = krb5_c_make_random_key(ctx, types[t], &key2);
        if (code)
            die("krb5_c_make_random_key", code);
        printf("%s\n {\"enctype\": %d, \"key\": ", t ? "," : "", types[t]);
        hex(key.contents, key.length);
        printf(", \"messages\": [");
        for (i = 0; i < sizeof(lens) / sizeof(*lens); i++) {
            if (i > 0)
                putchar(',');
            crypto_cipher(&key, KRB5_KEYUSAGE_AS_REQ_PA_ENC_TS, lens[i]);
        }
        /* Every key usage that RFC 4120 Section 7.5.1 and RFC 4121 assign. */
        for (usage = 1; usage <= 25; usage++) {
            putchar(',');
            crypto_cipher(&key, usage, 20);
        }
        printf("],\n  \"prf\": [");
        code = krb5_c_prf_length(ctx, types[t], &len);
        if (code)
            die("krb5_c_prf_length", code);
        for (i = 0; i < sizeof(seeds) / sizeof(*seeds); i++) {
            in = make_data((void *)seeds[i], strlen(seeds[i]));
            out = make_data(malloc(len), len);
            code = krb5_c_prf(ctx, &key, &in, &out);
            if (code)
                die("krb5_c_prf", code);
            printf("%s{\"input\": ", i ? "," : "");
            hex(in.data, in.length);
            printf(", \"output\": ");
            hex(out.data, out.length);
            putchar('}');
            free(out.data);
        }
        code = krb5_c_fx_cf2_simple(ctx, &key, "a", &key2, "b", &cf2);
        if (code)
            die("krb5_c_fx_cf2_simple", code);
        printf("],\n  \"key2\": ");
        hex(key2.contents, key2.length);
        printf(", \"cf2\": ");
        hex(cf2->contents, cf2->length);
        putchar('}');
        krb5_free_keyblock(ctx, cf2);
        krb5_free_keyblock_contents(ctx, &key);
        krb5_free_keyblock_contents(ctx, &key2);
    }
    printf("\n]}\n");
    return 0;
}

static krb5_error_code
kdc_exchange(krb5_context c, void *data, krb5_error_code code,
             const krb5_data *realm, const krb5_data *message,
             const krb5_data *reply, krb5_data **new_reply)
{
    sep();
    printf("\n  {\"request\": ");
    hex(message->data, message->length);
    printf(", \"reply\": ");
    if (reply != NULL)
        hex(reply->data, reply->length);
    else
        str(NULL);
    putchar('}');
    *new_reply = NULL;
    return code;
}

static void
session(const char *name, krb5_error_code code, krb5_creds *creds)
{
    printf(", \"%s\": ", name);
    if (code) {
        printf("{\"error\": ");
        str(krb5_get_error_message(ctx, code));
        putchar('}');
        return;
    }
    printf("{\"enctype\": %d, \"key\": ", creds->keyblock.enctype);
    hex(creds->keyblock.contents, creds->keyblock.length);
    printf(", \"flags\": %u, \"authtime\": %u, \"endtime\": %u, "
           "\"client\": ", creds->ticket_flags,
           (unsigned int)creds->times.authtime,
           (unsigned int)creds->times.endtime);
    principal(creds->client);
    printf(", \"server\": ");
    principal(creds->server);
    putchar('}');
}

static int
cmd_kdc(const char *name, const char *password, const char *service)
{
    krb5_principal client;
    krb5_creds tgt, in, *out = NULL;
    krb5_ccache cc;
    krb5_error_code as, tgs;

    as = krb5_parse_name(ctx, name, &client);
    if (as)
        die("krb5_parse_name", as);
    krb5_set_kdc_recv_hook(ctx, kdc_exchange, NULL);
    first = 1;
    printf("{\"exchanges\": [");
    as = krb5_get_init_creds_password(ctx, &tgt, client, password, NULL, NULL,
                                      0, NULL, NULL);
    memset(&in, 0, sizeof(in));
    tgs = as;
    if (!as) {
        if (krb5_cc_new_unique(ctx, "MEMORY", NULL, &cc) ||
            krb5_cc_initialize(ctx, cc, tgt.client) ||
            krb5_cc_store_cred(ctx, cc, &tgt) ||
            krb5_parse_name(ctx, service, &in.server))
            die("credential cache", 0);
        in.client = tgt.client;
        tgs = krb5_get_credentials(ctx, 0, cc, &in, &out);
    }
    putchar(']');
    session("tgt", as, &tgt);
    session("service", tgs, out);
    printf("}\n");
    return 0;
}

int
main(int argc, char *argv[])
{
    krb5_error_code code;

    if (argc < 2) {
        fprintf(stderr, "usage: mitfix command [args]\n");
        return 2;
    }
    if (strcmp(argv[1], "profile") == 0)
        return cmd_profile(argv + 2);
    code = krb5_init_context(&ctx);
    if (code)
        die("krb5_init_context", code);
    if (strcmp(argv[1], "deltat") == 0)
        return cmd_deltat();
    if (strcmp(argv[1], "princ") == 0)
        return cmd_princ();
    if (strcmp(argv[1], "s2k") == 0)
        return cmd_s2k();
    if (strcmp(argv[1], "ccache") == 0 && argc == 3)
        return cmd_ccache(argv[2]);
    if (strcmp(argv[1], "keytab") == 0 && argc == 3)
        return cmd_keytab(argv[2]);
    if (strcmp(argv[1], "ctx") == 0 && argc == 3)
        return cmd_ctx(argv[2]);
    if (strcmp(argv[1], "msgs") == 0)
        return cmd_msgs();
    if (strcmp(argv[1], "crypto") == 0)
        return cmd_crypto();
    if (strcmp(argv[1], "kdc") == 0 && argc == 5)
        return cmd_kdc(argv[2], argv[3], argv[4]);
    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}

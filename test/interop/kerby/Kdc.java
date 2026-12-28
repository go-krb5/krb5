// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

import java.io.File;

import org.apache.kerby.kerberos.kerb.server.KdcConfig;
import org.apache.kerby.kerberos.kerb.server.KdcConfigKey;
import org.apache.kerby.kerberos.kerb.server.SimpleKdcServer;

/** Runs a KDC of Apache Kerby for INTEROP.TEST on port 88. */
public class Kdc {
    static final String[] PASSWORDS = {"user", "plain"};

    public static void main(String[] args) throws Exception {
        File dir = new File("/var/krb5");

        SimpleKdcServer kdc = new SimpleKdcServer();
        kdc.getKdcConfig().setString(KdcConfigKey.ENCRYPTION_TYPES,
            "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 des3-cbc-sha1 arcfour-hmac");
        kdc.setWorkDir(dir);
        kdc.setKdcRealm("INTEROP.TEST");
        kdc.setKdcHost(args[0]);
        kdc.setKdcTcpPort(88);
        kdc.setKdcUdpPort(88);
        kdc.init();

        for (String name : PASSWORDS) {
            kdc.createPrincipal(name + "@INTEROP.TEST", "Passw0rd-" + name);
        }

        kdc.createPrincipal("HTTP/web.interop.test@INTEROP.TEST", "Passw0rd-web");
        kdc.exportPrincipal("HTTP/web.interop.test@INTEROP.TEST", new File(dir, "service.keytab"));
        kdc.exportPrincipal("user@INTEROP.TEST", new File(dir, "user.keytab"));
        kdc.start();

        System.out.println("ready");
        Thread.sleep(Long.MAX_VALUE);
    }
}

// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;

import org.apache.kerby.kerberos.kerb.client.KrbClient;

/** Writes a credential cache with the client of Apache Kerby. */
public class Kinit {
    public static void main(String[] args) throws Exception {
        String password = new BufferedReader(new InputStreamReader(System.in)).readLine();

        KrbClient client = new KrbClient();
        client.setKdcRealm("INTEROP.TEST");
        client.setKdcHost(args[0]);
        client.setKdcTcpPort(88);
        client.setAllowUdp(false);
        client.init();

        client.storeTicket(client.requestTgt(args[2] + "@INTEROP.TEST", password), new File(args[1]));
    }
}

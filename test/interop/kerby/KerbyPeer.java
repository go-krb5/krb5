// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

import java.security.PrivilegedExceptionAction;
import java.security.Security;

import javax.security.auth.Subject;
import javax.security.auth.login.LoginContext;

import org.apache.kerby.kerberos.kerb.gss.KerbyGssProvider;

/** Runs GssPeer with the GSS-API of Apache Kerby, which only takes the credentials of a subject and the names of principals. */
public class KerbyPeer {
    public static void main(String[] args) throws Exception {
        if (args.length > 2) {
            args[2] = args[2].replace('@', '/') + "@INTEROP.TEST";
        }

        Security.insertProviderAt(new KerbyGssProvider(), 1);

        LoginContext login = new LoginContext(args[0]);
        login.login();

        Subject.doAs(login.getSubject(), (PrivilegedExceptionAction<Void>) () -> {
            GssPeer.main(args);

            return null;
        });
    }
}

// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;

import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.ietf.jgss.GSSManager;
import org.ietf.jgss.GSSName;
import org.ietf.jgss.MessageProp;
import org.ietf.jgss.Oid;

/** What gsspeer.c does, with the GSS-API of the JDK. */
public class GssPeer {
    static final DataInputStream IN = new DataInputStream(System.in);
    static final DataOutputStream OUT = new DataOutputStream(System.out);

    static byte[] get() throws Exception {
        byte[] b = new byte[IN.readInt()];
        IN.readFully(b);
        return b;
    }

    static void put(byte[] b) throws Exception {
        OUT.writeInt(b.length);
        OUT.write(b);
        OUT.flush();
    }

    static void putWrapped(GSSContext ctx, String message) throws Exception {
        byte[] b = message.getBytes(StandardCharsets.UTF_8);
        put(ctx.wrap(b, 0, b.length, new MessageProp(0, true)));
    }

    static String getWrapped(GSSContext ctx) throws Exception {
        byte[] b = get();
        MessageProp prop = new MessageProp(0, true);
        byte[] plain = ctx.unwrap(b, 0, b.length, prop);

        if (!prop.getPrivacy() || prop.isDuplicateToken() || prop.isOldToken() || prop.isUnseqToken() || prop.isGapToken()) {
            throw new IllegalStateException("the message is not confidential or not in sequence: " + prop.getMinorString());
        }

        return new String(plain, StandardCharsets.UTF_8);
    }

    public static void main(String[] args) throws Exception {
        GSSManager manager = GSSManager.getInstance();
        Oid krb5 = new Oid("1.2.840.113554.1.2.2");
        Oid spnego = new Oid("1.3.6.1.5.5.2");

        if (args[0].equals("init")) {
            Oid mech = args[1].equals("spnego") ? spnego : krb5;
            GSSName to = manager.createName(args[2], GSSName.NT_HOSTBASED_SERVICE);
            GSSContext ctx = manager.createContext(to, mech, null, GSSContext.DEFAULT_LIFETIME);
            ctx.requestMutualAuth(true);
            ctx.requestConf(true);
            ctx.requestInteg(true);
            ctx.requestCredDeleg(args.length > 3);

            for (byte[] token = new byte[0]; !ctx.isEstablished(); ) {
                token = ctx.initSecContext(token, 0, token.length);

                if (token != null) {
                    put(token);
                }

                if (!ctx.isEstablished()) {
                    token = get();
                }
            }

            putWrapped(ctx, "hello");
            System.err.println(getWrapped(ctx));

            return;
        }

        GSSCredential cred = manager.createCredential(null, GSSCredential.INDEFINITE_LIFETIME,
            new Oid[] {krb5, spnego}, GSSCredential.ACCEPT_ONLY);
        GSSContext ctx = manager.createContext(cred);

        while (!ctx.isEstablished()) {
            byte[] token = get();
            token = ctx.acceptSecContext(token, 0, token.length);

            if (token != null) {
                put(token);
            }
        }

        putWrapped(ctx, ctx.getSrcName() + "|" + (ctx.getCredDelegState() ? "delegated" : "") + "|" + getWrapped(ctx));
    }
}

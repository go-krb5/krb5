// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.X509Certificate;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Sends its standard input to a URL, if there is any, and prints the answer and its status. */
public class HttpPeer {
    static final X509TrustManager TRUST = new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String type) {
        }

        public void checkServerTrusted(X509Certificate[] chain, String type) {
        }

        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    };

    public static void main(String[] args) throws Exception {
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, new TrustManager[] {TRUST}, null);
        HttpsURLConnection.setDefaultSSLSocketFactory(tls.getSocketFactory());
        HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);

        byte[] body = System.in.readAllBytes();
        HttpURLConnection c = (HttpURLConnection) new URL(args[0]).openConnection();

        if (body.length > 0) {
            c.setDoOutput(true);
            c.getOutputStream().write(body);
        }

        int status = c.getResponseCode();

        try (InputStream in = status < 400 ? c.getInputStream() : c.getErrorStream()) {
            System.out.write(in == null ? new byte[0] : in.readAllBytes());
        }

        System.out.print("\n" + status);
        System.out.flush();
    }
}

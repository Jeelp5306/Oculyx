package com.oculyx.siem;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Date;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** EC P-256 CSR generation and pinned-CA mTLS SSLContext builder (pure JCA, zero external libs). */
public final class SiemCrypto {

    private SiemCrypto() {}

    // OIDs for PKCS#10 CertificationRequest with CN=pending and ecdsa-with-SHA256.
    private static final byte[] OID_COMMON_NAME = {0x06, 0x03, 0x55, 0x04, 0x03};
    private static final byte[] OID_ECDSA_SHA256 = {0x06, 0x08, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x04, 0x03, 0x02};

    public static KeyPair generateEcKeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        return gen.generateKeyPair();
    }

    public static String encodePrivateKeyPem(PrivateKey key) {
        return toPem("PRIVATE KEY", key.getEncoded());
    }

    public static PrivateKey decodePrivateKeyPem(String pem) throws Exception {
        byte[] der = fromPem(pem, "PRIVATE KEY");
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    public static X509Certificate parseCertPem(String pem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
    }

    public static boolean needsRenewal(String certPem, long withinMillis) {
        try {
            X509Certificate cert = parseCertPem(certPem);
            long remaining = cert.getNotAfter().getTime() - new Date().getTime();
            return remaining <= withinMillis;
        } catch (Exception e) {
            return true;
        }
    }

    public static String buildCsrPem(PrivateKey priv, PublicKey pub) throws Exception {
        byte[] cnUtf8 = "pending".getBytes(StandardCharsets.UTF_8);
        byte[] atv = derSeq(OID_COMMON_NAME, derTag(0x0C, cnUtf8)); // UTF8String
        byte[] rdn = derTag(0x31, atv); // SET
        byte[] subject = derSeq(rdn);
        byte[] version = new byte[]{0x02, 0x01, 0x00}; // INTEGER 0
        byte[] spki = pub.getEncoded(); // Already valid X.509 SubjectPublicKeyInfo DER
        byte[] attrs = new byte[]{(byte) 0xA0, 0x00}; // [0] IMPLICIT empty attributes

        byte[] certReqInfo = derSeq(version, subject, spki, attrs);

        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(priv);
        sig.update(certReqInfo);
        byte[] signatureBytes = sig.sign();

        // BIT STRING: 0 unused bits prefix + signature DER
        byte[] bitStringPayload = new byte[signatureBytes.length + 1];
        bitStringPayload[0] = 0x00;
        System.arraycopy(signatureBytes, 0, bitStringPayload, 1, signatureBytes.length);

        byte[] sigAlg = derSeq(OID_ECDSA_SHA256);
        byte[] fullCsr = derSeq(certReqInfo, sigAlg, derTag(0x03, bitStringPayload));
        return toPem("CERTIFICATE REQUEST", fullCsr);
    }

    public static SSLContext buildPinnedSslContext(String caPem, String clientCertPem, String clientKeyPem)
            throws Exception {
        if (caPem == null || caPem.trim().isEmpty()) {
            throw new IllegalStateException("CA certificate (ca.crt) is required for TLS verification.");
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate caCert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(caPem.getBytes(StandardCharsets.UTF_8)));

        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        trustStore.setCertificateEntry("siem-ca", caCert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        KeyManagerFactory kmf = null;
        if (clientCertPem != null && clientKeyPem != null) {
            X509Certificate clientCert = parseCertPem(clientCertPem);
            PrivateKey clientKey = decodePrivateKeyPem(clientKeyPem);
            KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            keyStore.load(null, null);
            char[] pwd = "siem".toCharArray();
            keyStore.setKeyEntry("client", clientKey, pwd, new Certificate[]{clientCert});
            kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, pwd);
        }

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf != null ? kmf.getKeyManagers() : null, tmf.getTrustManagers(), null);
        return ctx;
    }

    public static String toPem(String type, byte[] der) {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----\n";
    }

    public static byte[] fromPem(String pem, String expectedType) {
        String begin = "-----BEGIN " + expectedType + "-----";
        String end = "-----END " + expectedType + "-----";
        int s = pem.indexOf(begin);
        int e = pem.indexOf(end);
        if (s < 0 || e < 0 || e <= s) {
            throw new IllegalArgumentException("Missing PEM markers for " + expectedType);
        }
        String body = pem.substring(s + begin.length(), e).replaceAll("\\s+", "");
        return Base64.getDecoder().decode(body);
    }

    private static byte[] derSeq(byte[]... parts) {
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            inner.write(p, 0, p.length);
        }
        return derTag(0x30, inner.toByteArray());
    }

    private static byte[] derTag(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else if (len < 256) {
            out.write(0x81);
            out.write(len);
        } else {
            out.write(0x82);
            out.write((len >> 8) & 0xFF);
            out.write(len & 0xFF);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }
}

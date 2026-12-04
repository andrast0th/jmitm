package jmitm;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Root CA that signs per-host leaf certificates on the fly.
 *
 * <p>Persisted in {@code <dir>/jmitm-ca.p12}; the public cert is exported as PEM and DER so it can be
 * installed into OS / browser / JVM trust stores.
 */
final class CertAuthority {
    private static final char[] STORE_PASS = "jmitm".toCharArray();
    private static final String ALIAS = "jmitm-ca";
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    private final SecureRandom random = new SecureRandom();
    private final PrivateKey caKey;
    private final X509Certificate caCert;
    /** One key pair shared by all leaf certs (same approach as mitmproxy): fast, and fine for a local CA. */
    private final KeyPair leafKeys;
    private final ConcurrentHashMap<String, X509Certificate[]> chains = new ConcurrentHashMap<>();
    final Path pemPath;
    final Path derPath;

    CertAuthority(Path dir) throws IOException, GeneralSecurityException {
        Files.createDirectories(dir);
        Path p12 = dir.resolve("jmitm-ca.p12");
        pemPath = dir.resolve("jmitm-ca.pem");
        derPath = dir.resolve("jmitm-ca.cer");
        KeyStore ks = KeyStore.getInstance("PKCS12");
        if (Files.exists(p12)) {
            try (InputStream in = Files.newInputStream(p12)) {
                ks.load(in, STORE_PASS);
            }
            caKey = (PrivateKey) ks.getKey(ALIAS, STORE_PASS);
            caCert = (X509Certificate) ks.getCertificate(ALIAS);
            Log.info("Loaded CA from " + p12);
        } else {
            KeyPair kp = rsa(2048);
            caKey = kp.getPrivate();
            try {
                caCert = createCa(kp);
            } catch (GeneralSecurityException | IOException e) {
                throw e;
            } catch (Exception e) {
                throw new GeneralSecurityException("Cannot create CA certificate", e);
            }
            ks.load(null, null);
            ks.setKeyEntry(ALIAS, caKey, STORE_PASS, new Certificate[] {caCert});
            try (OutputStream out = Files.newOutputStream(p12)) {
                ks.store(out, STORE_PASS);
            }
            restrictPermissions(p12);
            Log.info("Generated new CA in " + p12);
        }
        // Always (re)export the public cert so the files are present even if deleted.
        Files.write(derPath, caCert.getEncoded());
        Files.writeString(pemPath, toPem(caCert), StandardCharsets.US_ASCII);
        leafKeys = rsa(2048);
    }

    X509Certificate caCert() {
        return caCert;
    }

    PrivateKey leafKey() {
        return leafKeys.getPrivate();
    }

    /** Certificate chain [leaf, ca] for a hostname or IP literal; generated once and cached. */
    X509Certificate[] chainFor(String host) {
        return chains.computeIfAbsent(host.toLowerCase(java.util.Locale.ROOT), h -> {
            try {
                return new X509Certificate[] {createLeaf(h), caCert};
            } catch (Exception e) {
                throw new IllegalStateException("Cannot create certificate for " + h, e);
            }
        });
    }

    private KeyPair rsa(int bits) throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(bits, random);
        return g.generateKeyPair();
    }

    private X509Certificate createCa(KeyPair kp) throws Exception {
        String suffix = Long.toHexString(random.nextLong() & 0xffffffL);
        X500Name name = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, "jmitm Root CA " + suffix)
                .addRDN(BCStyle.O, "jmitm local interception CA")
                .build();
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                name, serial(), Date.from(now.minus(Duration.ofDays(2))),
                Date.from(now.plus(Duration.ofDays(3650))), name, kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kp.getPublic()));
        return sign(b, kp.getPrivate());
    }

    private X509Certificate createLeaf(String host) throws Exception {
        X500NameBuilder nb = new X500NameBuilder(BCStyle.INSTANCE);
        // CN is limited to 64 chars; SAN carries the real name anyway.
        nb.addRDN(BCStyle.CN, host.length() <= 64 ? host : host.substring(0, 64));
        nb.addRDN(BCStyle.O, "jmitm");
        PublicKey pub = leafKeys.getPublic();
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                caCert, serial(), Date.from(now.minus(Duration.ofDays(2))),
                // Short enough for Apple's/Chrome's validity limits on locally trusted certs.
                Date.from(now.plus(Duration.ofDays(180))), nb.build(), pub);
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        GeneralName san = isIpLiteral(host)
                ? new GeneralName(GeneralName.iPAddress, InetAddress.getByName(host).getHostAddress())
                : new GeneralName(GeneralName.dNSName, host);
        b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(san));
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(pub));
        b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(caCert));
        return sign(b, caKey);
    }

    private X509Certificate sign(X509v3CertificateBuilder b, PrivateKey key) throws Exception {
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(key);
        return new JcaX509CertificateConverter().getCertificate(b.build(signer));
    }

    private BigInteger serial() {
        return new BigInteger(127, random).add(BigInteger.ONE);
    }

    static boolean isIpLiteral(String host) {
        return IPV4.matcher(host).matches() || host.contains(":");
    }

    static String toPem(X509Certificate cert) throws GeneralSecurityException {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    private static void restrictPermissions(Path p) {
        try {
            Files.setPosixFilePermissions(p, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows: no POSIX permissions
        }
    }
}

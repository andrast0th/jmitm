package jmitm;

import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedKeyManager;

/**
 * Server-side key manager that presents a certificate for whatever host the client asked for: the SNI
 * name from the ClientHello, or (when the client sends no SNI, e.g. CONNECT to an IP) the CONNECT host.
 * The alias is simply the hostname.
 */
final class MitmKeyManager extends X509ExtendedKeyManager {
    private final CertAuthority ca;
    private final Map<Socket, String> fallbackHost = Collections.synchronizedMap(new WeakHashMap<>());

    MitmKeyManager(CertAuthority ca) {
        this.ca = ca;
    }

    void registerFallback(Socket s, String host) {
        fallbackHost.put(s, host);
    }

    static String sniHost(SSLSession session) {
        if (session instanceof ExtendedSSLSession) {
            for (SNIServerName n : ((ExtendedSSLSession) session).getRequestedServerNames()) {
                if (n instanceof SNIHostName) return ((SNIHostName) n).getAsciiName();
            }
        }
        return null;
    }

    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
        if (!"RSA".equals(keyType) && !"RSASSA-PSS".equals(keyType)) return null;
        String host = null;
        if (socket instanceof SSLSocket) host = sniHost(((SSLSocket) socket).getHandshakeSession());
        if (host == null) host = fallbackHost.get(socket);
        return host != null ? host : "localhost";
    }

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
        if (!"RSA".equals(keyType) && !"RSASSA-PSS".equals(keyType)) return null;
        String host = sniHost(engine.getHandshakeSession());
        return host != null ? host : engine.getPeerHost() != null ? engine.getPeerHost() : "localhost";
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
        return ca.chainFor(alias);
    }

    @Override
    public PrivateKey getPrivateKey(String alias) {
        return ca.leafKey();
    }

    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
        return null;
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
        return null;
    }

    @Override
    public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
        return null;
    }
}

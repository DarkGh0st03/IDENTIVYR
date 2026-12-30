package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.app.readplane.connector.Attempts;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ErrorClass;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.naming.AuthenticationException;
import javax.naming.CommunicationException;
import javax.naming.Context;
import javax.naming.LimitExceededException;
import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.NoPermissionException;
import javax.naming.PartialResultException;
import javax.naming.ReferralException;
import javax.naming.ServiceUnavailableException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.BasicControl;
import javax.naming.ldap.Control;
import javax.naming.ldap.InitialLdapContext;
import javax.naming.ldap.LdapContext;
import javax.naming.ldap.PagedResultsControl;
import javax.naming.ldap.PagedResultsResponseControl;
import javax.net.SocketFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * {@link Directory} over the JDK's LDAP provider (JNDI), LDAPS only (M1.3, ADR-040 §4).
 *
 * <ul>
 *   <li>TLS 1.3, with the target's CA as the only trust anchor (never the JDK default store) and LDAPS
 *       host-name verification of the domain controller's certificate; no setting relaxes either.
 *   <li>Simple bind as the discovery identity (its user principal name), over that TLS connection
 *       only; the password is read from the credential directory and never logged or kept in a
 *       {@code String}. No connection pooling, no referral chasing (a referral fails the search).
 *   <li>Read operations only: base-scope reads and paged subtree searches.
 * </ul>
 */
public final class JndiDirectory implements Directory {

    /** The discovery identity's password, a file of the read plane's credential directory. */
    public static final String PASSWORD_FILE = "active_directory_password";
    static final List<String> BINARY = List.of("objectGUID", "objectSid", "invocationId", "tokenGroups", "nTSecurityDescriptor",
            "schemaIDGUID", "attributeSecurityGUID");
    /** LDAP_SERVER_SD_FLAGS_OID with OWNER (1) and DACL (4), BER: SEQUENCE { INTEGER 5 } (MS-ADTS 3.1.1.3.4.1.11). */
    private static final Control OWNER_AND_DACL = new BasicControl("1.2.840.113556.1.4.801", Control.CRITICAL,
            new byte[] {0x30, 0x03, 0x02, 0x01, 0x05});
    private static final Pattern HOST = Pattern.compile("[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?");
    private static final Pattern UPN = Pattern.compile("[A-Za-z0-9._-]{1,64}@[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?");
    private static final ThreadLocal<SSLContext> CONNECTING = new ThreadLocal<>();

    /** How the JDK's provider writes the server's result code in front of the message of its exception. */
    private static final Pattern RESULT_CODE = Pattern.compile("^\\[LDAP: error code ([0-9]{1,5})[ \\]]");
    private static final int BUSY = 51;
    private static final int UNAVAILABLE = 52;

    private final LdapContext context;
    private final Attempts attempts;

    private JndiDirectory(LdapContext context, Attempts attempts) {
        this.context = context;
        this.attempts = attempts;
    }

    /**
     * Connections from settings {@code host} (the name the DC's certificate must carry), {@code port}
     * (default 636), {@code ca-file} (the target's CA, PEM, absolute path), {@code user} (the
     * discovery identity's user principal name), {@code connect-timeout} and {@code timeout}
     * (ISO-8601; defaults PT10S and PT60S), and the password file.
     */
    public static Factory factory(ConnectorConfiguration configuration, Path passwordFile) throws ConnectorException {
        String host = configuration.requiredSetting("host").strip();
        String user = configuration.requiredSetting("user").strip();
        if (!HOST.matcher(host).matches()) {
            throw ConnectorException.configuration("setting.invalid-host");
        }
        if (!UPN.matcher(user).matches()) {
            throw ConnectorException.configuration("setting.invalid-user");
        }
        int port;
        Duration connect;
        Duration timeout;
        Path ca;
        try {
            port = Integer.parseInt(configuration.setting("port").orElse("636").strip());
            connect = Duration.parse(configuration.setting("connect-timeout").orElse("PT10S").strip());
            timeout = Duration.parse(configuration.setting("timeout").orElse("PT60S").strip());
            ca = Path.of(configuration.requiredSetting("ca-file").strip());
        } catch (RuntimeException e) {
            throw ConnectorException.configuration("setting.invalid-connection");
        }
        if (port < 1 || port > 65535 || connect.isNegative() || connect.isZero() || timeout.isNegative() || timeout.isZero()
                || !ca.isAbsolute() || !passwordFile.isAbsolute()) {
            throw ConnectorException.configuration("setting.invalid-connection");
        }
        int connectMillis = (int) Math.min(Integer.MAX_VALUE, connect.toMillis());
        int readMillis = (int) Math.min(Integer.MAX_VALUE, timeout.toMillis());
        return attempts -> {
            while (true) {
                try {
                    Directory directory = open(host, port, ca, user, passwordFile, connectMillis, readMillis, attempts);
                    attempts.answered();
                    return directory;
                } catch (NamingException e) {
                    if (!temporary(e) || !attempts.again()) {
                        throw classify(e);
                    }
                }
            }
        };
    }

    private static Directory open(String host, int port, Path ca, String user, Path passwordFile, int connectMillis, int readMillis,
            Attempts attempts) throws DirectoryException, NamingException {
        SSLContext tls = tls(ca);
        char[] password = password(passwordFile);
        Hashtable<String, Object> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldaps://" + host + ":" + port);
        env.put(Context.SECURITY_PROTOCOL, "ssl");
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        env.put(Context.SECURITY_PRINCIPAL, user);
        env.put(Context.SECURITY_CREDENTIALS, password);
        env.put(Context.REFERRAL, "throw");
        env.put("java.naming.ldap.version", "3");
        env.put("java.naming.ldap.factory.socket", PinnedSocketFactory.class.getName());
        env.put("java.naming.ldap.attributes.binary", String.join(" ", BINARY));
        env.put("com.sun.jndi.ldap.connect.pool", "false");
        env.put("com.sun.jndi.ldap.connect.timeout", Integer.toString(connectMillis));
        env.put("com.sun.jndi.ldap.read.timeout", Integer.toString(readMillis));
        CONNECTING.set(tls);
        try {
            return new JndiDirectory(new InitialLdapContext(env, null), attempts);
        } finally {
            CONNECTING.remove();
            Arrays.fill(password, '\0');
        }
    }

    private static SSLContext tls(Path caFile) throws DirectoryException {
        try (InputStream in = Files.newInputStream(caFile)) {
            KeyStore anchors = KeyStore.getInstance("PKCS12");
            anchors.load(null, null);
            int n = 0;
            for (var cert : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                anchors.setCertificateEntry("target-ca-" + n++, (X509Certificate) cert);
            }
            if (n == 0) {
                throw new DirectoryException(ErrorClass.CONFIGURATION, "active-directory.invalid-ca-file");
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
            tmf.init(anchors);
            SSLContext context = SSLContext.getInstance("TLSv1.3");
            context.init(null, tmf.getTrustManagers(), null);
            return context;
        } catch (IOException | GeneralSecurityException e) {
            throw new DirectoryException(ErrorClass.CONFIGURATION, "active-directory.invalid-ca-file");
        }
    }

    private static char[] password(Path file) throws DirectoryException {
        byte[] bytes = null;
        try {
            bytes = Files.readAllBytes(file);
            CharBuffer chars = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            int end = chars.limit();
            while (end > 0 && (chars.get(end - 1) == '\n' || chars.get(end - 1) == '\r')) {
                end--;
            }
            char[] out = new char[end];
            chars.get(out, 0, end);
            Arrays.fill(chars.array(), '\0');
            if (end == 0) {
                throw new DirectoryException(ErrorClass.CONFIGURATION, "active-directory.credential-missing");
            }
            return out;
        } catch (IOException e) {
            throw new DirectoryException(ErrorClass.CONFIGURATION, "active-directory.credential-missing");
        } finally {
            if (bytes != null) {
                Arrays.fill(bytes, (byte) 0);
            }
        }
    }

    @Override
    public Optional<Entry> read(String dn, Collection<String> attributes) throws DirectoryException {
        while (true) {
            try {
                context.setRequestControls(null);
                Attributes a = context.getAttributes(name(dn), attributes.toArray(String[]::new));
                attempts.answered();
                return Optional.of(entry(dn, a));
            } catch (NameNotFoundException e) {
                attempts.answered();
                return Optional.empty();
            } catch (NamingException e) {
                if (!refused(e) || !attempts.again()) {
                    throw classify(e);
                }
            }
        }
    }

    /**
     * A DN as a name; an extended form such as {@code <SID=S-1-5-...>} (MS-ADTS 3.1.1.3.1.2.4) is not DN
     * syntax and is passed to the server unparsed, as the single component of a composite name.
     */
    static javax.naming.Name name(String dn) throws NamingException {
        if (dn.startsWith("<SID=S-1-") && dn.endsWith(">") && dn.matches("<SID=S-1-[0-9-]{1,180}>")) {
            return new javax.naming.CompositeName().add(dn);
        }
        return new javax.naming.ldap.LdapName(dn);
    }

    @Override
    public void search(String base, String filter, Collection<String> attributes, int pageSize, EntryHandler each)
            throws DirectoryException {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        controls.setReturningAttributes(attributes.toArray(String[]::new));
        controls.setReturningObjFlag(false);
        byte[] cookie = null;
        boolean more = true;
        try {
            while (more) {
                Control page = new PagedResultsControl(pageSize, cookie, Control.CRITICAL);
                context.setRequestControls(attributes.contains("nTSecurityDescriptor") ? new Control[] {page, OWNER_AND_DACL}
                        : new Control[] {page});
                if (!search(base, filter, controls, each)) {
                    continue; // the same page again, with the same cookie
                }
                cookie = null;
                Control[] response = context.getResponseControls();
                if (response != null) {
                    for (Control c : response) {
                        if (c instanceof PagedResultsResponseControl prc) {
                            cookie = prc.getCookie();
                        }
                    }
                }
                more = cookie != null && cookie.length > 0;
            }
        } catch (NamingException e) {
            throw classify(e);
        } catch (IOException e) {
            throw new DirectoryException(ErrorClass.UNAVAILABLE, "active-directory.unavailable");
        } finally {
            try {
                context.setRequestControls(null);
            } catch (NamingException ignored) {
                // The connection is closed after the run anyway.
            }
        }
    }

    /**
     * One page. False if the server refused it for the moment, before any entry of it, and it may be asked again; a page
     * refused after some of its entries fails, because asking again would hand them over twice.
     */
    private boolean search(String base, String filter, SearchControls controls, EntryHandler each)
            throws DirectoryException, NamingException {
        boolean handed = false;
        try {
            NamingEnumeration<SearchResult> results = context.search(new javax.naming.ldap.LdapName(base), filter, controls);
            try {
                while (results.hasMore()) {
                    SearchResult r = results.next();
                    handed = true;
                    each.entry(entry(r.getNameInNamespace(), r.getAttributes()));
                }
            } finally {
                results.close();
            }
        } catch (NamingException e) {
            if (!handed && refused(e) && attempts.again()) {
                return false;
            }
            throw e;
        }
        attempts.answered();
        return true;
    }

    @Override
    public void searchDomain(String namingContext, String filter, Collection<String> attributes, EntryHandler each)
            throws DirectoryException {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        controls.setReturningAttributes(attributes.toArray(String[]::new));
        controls.setReturningObjFlag(false);
        controls.setCountLimit(2);
        try {
            context.setRequestControls(null);
            context.addToEnvironment(Context.REFERRAL, "ignore");
            boolean done = false;
            while (!done) {
                try {
                    done = search(namingContext, filter, controls, each);
                } catch (PartialResultException continuationReferences) {
                    // The other naming contexts below the domain (DNS partitions): not part of this lookup.
                    done = true;
                }
            }
        } catch (NamingException e) {
            throw classify(e);
        } finally {
            try {
                context.addToEnvironment(Context.REFERRAL, "throw");
            } catch (NamingException ignored) {
                // The connection is closed after the run anyway.
            }
        }
    }

    private static Entry entry(String dn, Attributes attributes) throws NamingException {
        Map<String, List<Object>> out = new LinkedHashMap<>();
        NamingEnumeration<? extends Attribute> all = attributes.getAll();
        while (all.hasMore()) {
            Attribute a = all.next();
            List<Object> values = new ArrayList<>(a.size());
            NamingEnumeration<?> v = a.getAll();
            while (v.hasMore()) {
                values.add(v.next());
            }
            out.put(a.getID().toLowerCase(Locale.ROOT), List.copyOf(values));
        }
        return new Entry(dn, out);
    }

    /** The result code of the server's own refusal, or -1 if the failure is not one. */
    private static int resultCode(NamingException e) {
        Matcher m = RESULT_CODE.matcher(e.getMessage() == null ? "" : e.getMessage());
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    /** Whether the server answered that it is busy or unavailable. */
    private static boolean refused(NamingException e) {
        int code = resultCode(e);
        return code == BUSY || code == UNAVAILABLE;
    }

    /** Whether a connection refused with this may succeed later with nothing changed: a refusal of the moment, or no server yet. */
    static boolean temporary(NamingException e) {
        return refused(e) || e.getCause() instanceof ConnectException;
    }

    static DirectoryException classify(NamingException e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SSLHandshakeException || t instanceof javax.net.ssl.SSLPeerUnverifiedException) {
                return new DirectoryException(ErrorClass.AUTHENTICATION, "active-directory.tls-failed");
            }
        }
        if (e instanceof AuthenticationException) {
            return new DirectoryException(ErrorClass.AUTHENTICATION, "active-directory.authentication-failed");
        }
        if (e instanceof NoPermissionException) {
            return new DirectoryException(ErrorClass.AUTHORIZATION, "active-directory.permission-denied");
        }
        if (e instanceof NameNotFoundException) {
            return new DirectoryException(ErrorClass.CONFIGURATION, "active-directory.base-not-found");
        }
        if (e instanceof ReferralException || e instanceof PartialResultException) {
            return new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.referral");
        }
        if (e instanceof LimitExceededException) {
            return new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.limit-exceeded");
        }
        if (refused(e)) {
            return new DirectoryException(ErrorClass.UNAVAILABLE,
                    resultCode(e) == BUSY ? "active-directory.busy" : "active-directory.service-unavailable");
        }
        if (e instanceof CommunicationException || e instanceof ServiceUnavailableException) {
            return new DirectoryException(ErrorClass.UNAVAILABLE, "active-directory.unavailable");
        }
        if (e.getCause() instanceof java.net.SocketTimeoutException || e.getMessage() != null && e.getMessage().contains("timed out")) {
            return new DirectoryException(ErrorClass.TIMEOUT, "active-directory.timeout");
        }
        return new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.query-failed");
    }

    @Override
    public void close() {
        try {
            context.close();
        } catch (NamingException ignored) {
            // Nothing more to release.
        }
    }

    /**
     * The socket factory JNDI instantiates by name: TLS 1.3 from the context pinned for the
     * connection being opened (on this thread), with LDAPS endpoint identification.
     */
    public static final class PinnedSocketFactory extends SocketFactory {

        private final SSLContext context;

        private PinnedSocketFactory(SSLContext context) {
            this.context = context;
        }

        public static SocketFactory getDefault() {
            SSLContext context = CONNECTING.get();
            if (context == null) {
                throw new IllegalStateException("no directory connection is being opened on this thread");
            }
            return new PinnedSocketFactory(context);
        }

        private Socket configure(Socket s) {
            SSLSocket socket = (SSLSocket) s;
            SSLParameters p = socket.getSSLParameters();
            p.setProtocols(new String[] {"TLSv1.3"});
            p.setEndpointIdentificationAlgorithm("LDAPS");
            socket.setSSLParameters(p);
            return socket;
        }

        @Override
        public Socket createSocket() throws IOException {
            return configure(context.getSocketFactory().createSocket());
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            return configure(context.getSocketFactory().createSocket(host, port));
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
            return configure(context.getSocketFactory().createSocket(host, port, localHost, localPort));
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            throw new IOException("connections by address are not allowed: the host name must be verified");
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
            throw new IOException("connections by address are not allowed: the host name must be verified");
        }
    }
}

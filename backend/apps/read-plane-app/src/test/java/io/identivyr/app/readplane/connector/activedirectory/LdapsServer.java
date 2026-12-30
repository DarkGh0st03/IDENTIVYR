package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;

/**
 * Just enough of an LDAPS server to answer a bind and a search with any result code, over the real JDK provider: a real
 * domain controller cannot be told to be busy at a given request. A search returns two pages of one entry each.
 */
final class LdapsServer implements AutoCloseable {

    static final int BIND = 0x60;
    static final int SEARCH = 0x63;

    /** One request the server received: its operation, and the cookie of the page it asks for, if it asks for one. */
    record Request(int operation, String cookie) {
    }

    /** The result code of the answer to the request with this number (from 1) among those of its operation. */
    interface Results {
        int code(Request request, int number);
    }

    final List<Request> requests = new CopyOnWriteArrayList<>();
    /** Send the entry of a page also in front of a refusal. */
    volatile boolean entryBeforeRefusal;
    private final SSLServerSocket socket;
    private final Results results;

    LdapsServer(TestServicePki pki, int port, Results results) throws IOException, GeneralSecurityException {
        this.results = results;
        Store store = pki.issue(null, TestServicePki.Usage.SERVER);
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store.path())) {
            keys.load(in, store.password());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
        kmf.init(keys, store.password());
        SSLContext tls = SSLContext.getInstance("TLSv1.3");
        tls.init(kmf.getKeyManagers(), null, null);
        socket = (SSLServerSocket) tls.getServerSocketFactory().createServerSocket(port, 50, InetAddress.getByName("localhost"));
        Thread.ofVirtual().start(() -> {
            while (!socket.isClosed()) {
                try {
                    Socket s = socket.accept();
                    Thread.ofVirtual().start(() -> serve(s));
                } catch (IOException e) {
                    return;
                }
            }
        });
    }

    int port() {
        return socket.getLocalPort();
    }

    long count(int operation) {
        return requests.stream().filter(r -> r.operation() == operation).count();
    }

    static Path password(Path directory) throws IOException {
        return Files.writeString(directory.resolve(JndiDirectory.PASSWORD_FILE), "not-a-real-password\n");
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }

    private void serve(Socket s) {
        AtomicInteger page = new AtomicInteger();
        try (s) {
            DataInputStream in = new DataInputStream(s.getInputStream());
            while (true) {
                byte[] message = read(in);
                // SEQUENCE content: INTEGER id, then the operation, then the controls.
                int idEnd = 2 + message[1];
                byte[] id = Arrays.copyOf(message, idEnd);
                int operation = message[idEnd] & 0xff;
                if (operation != BIND && operation != SEARCH) {
                    return; // unbind
                }
                boolean paged = contains(message, "1.2.840.113556.1.4.319");
                String cookie = !paged ? "" : contains(message, "page-2") ? "page-2" : "first";
                Request request = new Request(operation, cookie);
                requests.add(request);
                int code = results.code(request, (int) count(operation));
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                if (operation == SEARCH && (code == 0 || entryBeforeRefusal)) {
                    byte[] attribute = tlv(0x30, concat(text("cn"), tlv(0x31, text("value"))));
                    out.write(tlv(0x30, concat(id, tlv(0x64, concat(text("CN=" + (paged ? cookie : "read") + ",DC=test"), tlv(0x30, attribute))))));
                }
                byte[] result = concat(tlv(0x0a, new byte[] {(byte) code}), text(""), text("a text that quotes [LDAP: error code 51 - Busy]"));
                byte[] done = concat(id, tlv(operation == BIND ? 0x61 : 0x65, result));
                if (paged && code == 0) {
                    byte[] value = tlv(0x30, concat(tlv(0x02, new byte[] {0}), text(cookie.equals("first") ? "page-2" : "")));
                    done = concat(done, tlv(0xa0, tlv(0x30, concat(text("1.2.840.113556.1.4.319"), tlv(0x04, value)))));
                }
                out.write(tlv(0x30, done));
                s.getOutputStream().write(out.toByteArray());
                s.getOutputStream().flush();
            }
        } catch (IOException e) {
            // The client has gone.
        }
    }

    private static byte[] read(DataInputStream in) throws IOException {
        in.readByte();
        int length = in.readUnsignedByte();
        if (length > 0x80) {
            int n = length & 0x7f;
            length = 0;
            for (int i = 0; i < n; i++) {
                length = length << 8 | in.readUnsignedByte();
            }
        }
        byte[] content = new byte[length];
        in.readFully(content);
        return content;
    }

    private static boolean contains(byte[] message, String text) {
        return new String(message, StandardCharsets.ISO_8859_1).contains(text);
    }

    private static byte[] text(String s) {
        return tlv(0x04, s.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] tlv(int tag, byte[] content) {
        if (content.length > 127) {
            return concat(new byte[] {(byte) tag, (byte) 0x82, (byte) (content.length >> 8), (byte) content.length}, content);
        }
        return concat(new byte[] {(byte) tag, (byte) content.length}, content);
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new ArrayList<>(List.of(parts)).forEach(out::writeBytes);
        return out.toByteArray();
    }
}

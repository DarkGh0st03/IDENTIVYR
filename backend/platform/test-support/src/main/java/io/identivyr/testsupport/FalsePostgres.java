package io.identivyr.testsupport;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.net.ssl.SSLSocket;

/**
 * What another local user could start on the port of a stopped database: it speaks enough of PostgreSQL's protocol to
 * ask for a password, or to ask for none, and keeps everything it receives.
 */
public final class FalsePostgres implements AutoCloseable {

    /** What it asks the client for. */
    public enum Asks {
        /** Nothing: the client may go on and send its queries. */
        NOTHING(0),
        PASSWORD_IN_CLEAR(3),
        MD5(5);

        private final int code;

        Asks(int code) {
            this.code = code;
        }
    }

    private static final int SSL_REQUEST = 80877103;
    private static final int GSS_REQUEST = 80877104;

    private final ServerSocket listener = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
    private final Asks asks;
    private final TestDatabaseCertificate certificate;
    private final ByteArrayOutputStream received = new ByteArrayOutputStream();
    private int contacts;
    private int connections;

    /** @param certificate what it shows a client that wants TLS; null if it has no TLS */
    public FalsePostgres(Asks asks, TestDatabaseCertificate certificate) throws IOException {
        this.asks = asks;
        this.certificate = certificate;
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket client = listener.accept();
                    Thread.ofVirtual().start(() -> serve(client));
                }
            } catch (IOException e) {
                // Closed.
            }
        });
    }

    public int port() {
        return listener.getLocalPort();
    }

    /** Everything that clients sent after their first message, which names the user and the database. */
    public synchronized String received() {
        return received.toString(StandardCharsets.ISO_8859_1);
    }

    /** How many clients came. A test in which none did proves nothing. */
    public synchronized int contacts() {
        return contacts;
    }

    /** How many clients accepted this server far enough to name their user and database. */
    public synchronized int connections() {
        return connections;
    }

    private void serve(Socket plain) {
        try (plain) {
            synchronized (this) {
                contacts++;
            }
            DataInputStream in = new DataInputStream(plain.getInputStream());
            OutputStream out = plain.getOutputStream();
            while (true) {
                byte[] first = in.readNBytes(in.readInt() - 4);
                int code = ByteBuffer.wrap(first).getInt();
                if (code != SSL_REQUEST && code != GSS_REQUEST) {
                    break;
                }
                if (code == SSL_REQUEST && certificate != null) {
                    out.write('S');
                    SSLSocket secure = (SSLSocket) certificate.server().getSocketFactory().createSocket(plain, null, true);
                    secure.setUseClientMode(false);
                    in = new DataInputStream(secure.getInputStream());
                    out = secure.getOutputStream();
                } else {
                    out.write('N');
                }
            }
            synchronized (this) {
                connections++;
            }
            ByteBuffer request = ByteBuffer.allocate(32).put((byte) 'R').putInt(asks == Asks.MD5 ? 12 : 8).putInt(asks.code);
            if (asks == Asks.MD5) {
                request.putInt(0x01020304);
            }
            if (asks == Asks.NOTHING) {
                request.put((byte) 'Z').putInt(5).put((byte) 'I');
            }
            out.write(request.array(), 0, request.position());
            // One message is enough: then it hangs up, so that a client that fell for it does not wait for ever.
            int first = in.read();
            if (first >= 0) {
                byte[] message = in.readNBytes(in.readInt() - 4);
                synchronized (this) {
                    received.write(first);
                    received.writeBytes(message);
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            // The client went away.
        }
    }

    @Override
    public void close() throws IOException {
        listener.close();
    }
}

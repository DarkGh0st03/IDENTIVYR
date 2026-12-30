package io.identivyr.app.core.command;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;

/** A destination with room for a number of bytes, like a full disk: it takes what fits and then refuses every write. */
public final class LimitedOutput extends OutputStream {

    private final ByteArrayOutputStream taken = new ByteArrayOutputStream();
    private final int space;

    public LimitedOutput(int space) {
        this.space = space;
    }

    public byte[] taken() {
        return taken.toByteArray();
    }

    @Override
    public void write(int b) throws IOException {
        write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] bytes, int offset, int length) throws IOException {
        int fits = Math.min(length, space - taken.size());
        taken.write(bytes, offset, fits);
        if (fits < length) {
            throw new IOException("No space left on device");
        }
    }
}

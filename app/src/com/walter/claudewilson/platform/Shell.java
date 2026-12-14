package com.walter.claudewilson.platform;

import com.walter.claudewilson.model.Text;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Runs one short-lived binary argument vector and returns what it wrote.
 *
 * <p>Drains child stdout/stderr on a bounded daemon thread while the calling thread enforces a
 * hard {@link Process#waitFor(long, TimeUnit)} deadline and {@link Process#destroyForcibly()} on
 * timeout, preventing a hung child that keeps stdout open from blocking forever.
 */
public final class Shell {
    private static final Charset UTF_8 = Charset.forName("UTF-8");
    private static final long TIMEOUT_MS = 2000L;
    private static final int MAX_LINES = 4096;
    private static final int MAX_CHARS = 262144;

    private Shell() {
    }

    /** First line of output, or unreadable. */
    public static Text firstLine(String... argv) {
        return run(argv, true);
    }

    /** All output, or unreadable. */
    public static Text all(String... argv) {
        return run(argv, false);
    }

    private static Text run(final String[] argv, boolean firstLineOnly) {
        Process process = null;
        try {
            process = new ProcessBuilder(argv).redirectErrorStream(true).start();
            try {
                process.getOutputStream().close();
            } catch (Exception ignored) {
            }
            final Process child = process;
            final List<String> lines = new ArrayList<String>();
            Thread readerThread = new Thread(new Runnable() {
                @Override
                public void run() {
                    BufferedReader reader = null;
                    try {
                        reader = new BufferedReader(
                                new InputStreamReader(child.getInputStream(), UTF_8));
                        int chars = 0;
                        String line;
                        while ((line = reader.readLine()) != null) {
                            if (lines.size() < MAX_LINES && chars < MAX_CHARS) {
                                int remain = MAX_CHARS - chars;
                                String kept = line.length() > remain
                                        ? line.substring(0, remain) : line;
                                synchronized (lines) {
                                    lines.add(kept);
                                }
                                chars += kept.length() + 1;
                            } else {
                                char[] discard = new char[1024];
                                while (reader.read(discard) != -1) {
                                    // Drain remaining bytes so child does not stall on full pipe.
                                }
                                break;
                            }
                        }
                    } catch (Exception ignored) {
                    } finally {
                        if (reader != null) {
                            try {
                                reader.close();
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }
            }, "cw-shell-drain");
            readerThread.setDaemon(true);
            readerThread.start();

            if (!process.waitFor(TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                try {
                    process.getInputStream().close();
                } catch (Exception ignored) {
                }
                try {
                    readerThread.join(200L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
                Diag.warn("shell", "timeout: " + String.join(" ", argv), null);
                return Text.unreadable();
            }

            try {
                readerThread.join(500L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }

            int exit = process.exitValue();
            List<String> snapshot;
            synchronized (lines) {
                snapshot = new ArrayList<String>(lines);
            }
            if (exit != 0) {
                Diag.warn("shell", "exit " + exit + ": " + String.join(" ", argv)
                        + ": " + String.join(" ", snapshot), null);
                return Text.unreadable();
            }
            if (snapshot.isEmpty()) {
                return Text.of("");
            }
            return Text.of(firstLineOnly ? snapshot.get(0) : String.join("\n", snapshot));
        } catch (Exception e) {
            Diag.warn("shell", "failed: " + String.join(" ", argv), e);
            return Text.unreadable();
        } finally {
            if (process != null) {
                process.destroyForcibly();
            }
        }
    }
}

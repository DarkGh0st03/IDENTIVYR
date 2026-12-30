package io.identivyr.app.core.projection;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.DriverPropertyInfo;
import java.sql.SQLException;
import java.util.Properties;
import java.util.Set;
import java.util.logging.Logger;

/** Stands in front of the driver of PostgreSQL while it is open, so that a test can fail a command that connects by itself. */
final class CutDriver implements Driver, AutoCloseable {

    interface Hook {

        /**
         * Before a statement is prepared, a commit, a rollback, a change of mode or a close.
         *
         * @param statement the SQL, {@code commit}, {@code rollback}, {@code setAutoCommit} or {@code close}
         * @return whether the real call follows
         */
        boolean before(Connection real, String statement) throws SQLException;
    }

    private final Driver real = new org.postgresql.Driver();
    private final Hook hook;

    CutDriver(Hook hook) throws SQLException {
        this.hook = hook;
        org.postgresql.Driver.deregister();
        DriverManager.registerDriver(this);
    }

    @Override
    public Connection connect(String url, Properties info) throws SQLException {
        Connection c = real.connect(url, info);
        return c == null ? null : (Connection) Proxy.newProxyInstance(CutDriver.class.getClassLoader(), new Class<?>[] {Connection.class},
                (proxy, method, args) -> {
                    String point = method.getName().equals("prepareStatement") ? (String) args[0] : method.getName();
                    if ((method.getName().equals("prepareStatement") || Set.of("commit", "rollback", "setAutoCommit", "close").contains(point)) && !hook.before(c, point)) {
                        return null;
                    }
                    try {
                        return method.invoke(c, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }

    @Override
    public boolean acceptsURL(String url) throws SQLException {
        return real.acceptsURL(url);
    }

    @Override
    public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) throws SQLException {
        return real.getPropertyInfo(url, info);
    }

    @Override
    public int getMajorVersion() {
        return real.getMajorVersion();
    }

    @Override
    public int getMinorVersion() {
        return real.getMinorVersion();
    }

    @Override
    public boolean jdbcCompliant() {
        return real.jdbcCompliant();
    }

    @Override
    public Logger getParentLogger() {
        return Logger.getLogger("org.postgresql");
    }

    @Override
    public void close() throws SQLException {
        DriverManager.deregisterDriver(this);
        org.postgresql.Driver.register();
    }
}

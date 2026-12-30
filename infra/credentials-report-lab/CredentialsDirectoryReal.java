package io.identivyr.access.directory;

import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.projection.PublishedSource;
import io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryConnector;
import io.identivyr.app.readplane.connector.activedirectory.JndiDirectory;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Real-source laboratory for credentials-report on Active Directory. Driven by credentials-directory-vero.sh: a real
 * Samba AD domain controller (ad-lab.sh) holds user and computer accounts with varied password/account dates. This
 * program runs the REAL ActiveDirectoryConnector against it as the discovery identity over LDAPS, WITH
 * {@code collect-account-dates=true} (the setting the product would switch on), puts the result through the real store,
 * projection and loader of the core, runs the SAME reader the command uses (CredentialsDirectory), and prints one line
 * per credential. The script then compares each date against the DC's own pwdLastSet / accountExpires /
 * msDS-UserPasswordExpiryTimeComputed / lastLogonTimestamp, in both directions.
 *
 * args: host user caFile baseDn domainSid passwordFile
 */
public final class CredentialsDirectoryReal {

    public static void main(String[] args) throws Exception {
        String host = args[0], user = args[1], caFile = args[2], baseDn = args[3], sid = args[4], passwordFile = args[5];
        ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("ad-lab"), new SourceSystemKey("ad"),
                Map.of("host", host, "user", user, "ca-file", caFile, "base-dns", baseDn, "domain-sid", sid,
                        "max-objects", "200000", "collect-account-dates", "true"));
        ActiveDirectoryConnector connector = new ActiveDirectoryConnector(config, Clock.systemUTC(),
                JndiDirectory.factory(config, Path.of(passwordFile)));
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(
                new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)),
                new ObservationSink() {
                    public void object(ObjectObservation o) { objects.add(o); }
                    public void relationship(RelationshipObservation r) { relationships.add(r); }
                });
        Loaded loaded = new PublishedSource().publish("ad", "active-directory", objects, relationships, result);
        SourceFacts s = loaded.sources().get("ad");
        Instant asOf = loaded.context().evaluatedAt();
        dumpFacts(s.objects()); // optional: every fact the loader read back from the store, for the secret-search check
        CredentialsDirectory.Report report = new CredentialsDirectory().of(s.state(), s.objects(), asOf);
        // TSV: sam  type  changed_at  password_expiry  account_expiry  persistent  existence  last_sign_in
        for (CredentialsDirectory.Credential c : report.credentials()) {
            System.out.println(c.subjectName() + "\t" + c.subject().type() + "\t" + c.changedAt() + "\t" + c.passwordExpiry()
                    + "\t" + c.accountExpiry() + "\t" + c.persistent() + "\t" + c.existence() + "\t"
                    + (c.lastSignIn() == null ? "-" : c.lastSignIn()));
        }
        System.err.println("credentials " + report.credentials().size() + ", missing " + report.missing().size()
                + ", objects " + objects.size());
        report.missing().forEach(m -> System.err.println("  missing " + m.reason() + " " + m.detail()));
    }

    /** When IDV_FACTS_DUMP is set, write every fact the loader read back from the store (the projection) — so the
     *  secret-search check can confirm no password value is among them. */
    static void dumpFacts(java.util.Collection<io.identivyr.observation.projection.Projection.ObjectState> objects) throws Exception {
        String path = System.getenv("IDV_FACTS_DUMP");
        if (path == null) return;
        try (java.io.Writer w = java.nio.file.Files.newBufferedWriter(Path.of(path))) {
            for (io.identivyr.observation.projection.Projection.ObjectState o : objects) {
                if (o.applicableVersion() == null) continue;
                for (Map.Entry<String, String> f : o.applicableVersion().facts().entrySet()) {
                    w.write(o.type() + "\t" + o.nativeId() + "\t" + f.getKey() + "\t" + f.getValue() + "\n");
                }
            }
        }
    }
}

package io.identivyr.access.directory;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Work;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.projection.PublishedSource;
import io.identivyr.app.readplane.connector.activedirectory.ActiveDirectoryConnector;
import io.identivyr.app.readplane.connector.activedirectory.JndiDirectory;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.RunId;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.RelationshipObservation;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Real-source laboratory for privileged-report on Active Directory. Driven by privileged-directory-vero.sh: a real
 * Samba AD domain controller (ad-lab.sh) holds a declared privileged group with direct and nested members; this
 * program runs the REAL ActiveDirectoryConnector against it as the discovery identity over LDAPS, puts the result
 * through the real store, projection and loader, runs the SAME reader the command uses (DirectoryPrivileges) with that
 * one group declared, and prints every ad-member subject. The script then compares with the DC's own transitive
 * membership (LDAP_MATCHING_RULE_IN_CHAIN).
 *
 * args: host user caFile baseDn domainSid passwordFile declaredGroupSam
 */
public final class PrivilegedDirectoryReal {

    public static void main(String[] args) throws Exception {
        String host = args[0], user = args[1], caFile = args[2], baseDn = args[3], sid = args[4], passwordFile = args[5], group = args[6];
        String key = group.toLowerCase(Locale.ROOT);
        ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("ad-lab"), new SourceSystemKey("ad"),
                Map.of("host", host, "user", user, "ca-file", caFile, "base-dns", baseDn, "domain-sid", sid, "max-objects", "200000"));
        ActiveDirectoryConnector connector = new ActiveDirectoryConnector(config, Clock.systemUTC(),
                JndiDirectory.factory(config, Path.of(passwordFile)));
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector.discoverFull(new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)),
                new ObservationSink() {
                    public void object(ObjectObservation o) { objects.add(o); }
                    public void relationship(RelationshipObservation r) { relationships.add(r); }
                });
        Loaded loaded = new PublishedSource().publish("ad", "active-directory", objects, relationships, result);
        SourceFacts s = loaded.sources().get("ad");
        DirectoryFacts facts = new DirectoryFacts(s.state(), s.objects(), s.relationships(), s.coverage());
        DirectoryPrivileges.Declared declared = new DirectoryPrivileges.Declared() {
            public Optional<String> match(String groupSamName) {
                return group.equalsIgnoreCase(groupSamName) ? Optional.of(key) : Optional.empty();
            }
            public boolean admits(String declaredKey, EntityRef principal, String principalName) { return false; }
            public java.util.Collection<String> all() { return List.of(key); }
        };
        DirectoryPrivileges.Report report = new DirectoryPrivileges().of(s.objects(), facts, s.state(), loaded.context(), declared, Work.atMost(5_000_000));
        for (DirectoryPrivileges.Row r : report.rows()) {
            System.out.println(r.subjectName() + "\t" + r.subject().type() + "\t" + r.certain());
        }
        System.err.println("rows " + report.rows().size() + ", missing " + report.missing().size()
                + ", objects " + objects.size() + ", relationships " + relationships.size());
        report.missing().forEach(m -> System.err.println("  missing " + m.criterion() + " " + m.reason().code() + " " + m.reason().detail()));
    }
}

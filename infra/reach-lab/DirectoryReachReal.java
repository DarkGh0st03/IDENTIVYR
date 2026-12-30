package io.identivyr.access.directory;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * What each account, computer and group of a real directory reaches (FR-049), from what the real connector reads as the discovery identity,
 * through the real store, projection and loader. Run by {@code directory-reach.sh}, which compares it with the domain controller.
 *
 * <p>One line for each principal, separated by tabs: its id; how many groups are known; of how many it cannot be told; those; the reasons; and
 * for each group on a line its id, how, whether it is confirmed, and the groups on the way.
 *
 * <p>args: host user caFile baseDn domainSid passwordFile
 */
public final class DirectoryReachReal {

    private DirectoryReachReal() {
    }

    public static void main(String[] args) throws Exception {
        ConnectorConfiguration config = new ConnectorConfiguration(new ConnectorInstanceId("ad-lab"), new SourceSystemKey("ad"),
                Map.of("host", args[0], "user", args[1], "ca-file", args[2], "base-dns", args[3], "domain-sid", args[4], "max-objects", "200000"));
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = new ActiveDirectoryConnector(config, Clock.systemUTC(), JndiDirectory.factory(config, Path.of(args[5])))
                .discoverFull(new DiscoveryRequest(RunId.random(), Clock.systemUTC().instant().plusSeconds(600)), new ObservationSink() {
                    @Override
                    public void object(ObjectObservation o) {
                        objects.add(o);
                    }

                    @Override
                    public void relationship(RelationshipObservation r) {
                        relationships.add(r);
                    }
                });
        Loaded loaded = new PublishedSource().publish("ad", "active-directory", objects, relationships, result);
        SourceFacts s = loaded.sources().get("ad");
        DirectoryFacts facts = new DirectoryFacts(s.state(), s.objects(), s.relationships(), s.coverage());
        DirectoryReach reach = new DirectoryReach();
        s.objects().stream().map(o -> new EntityRef("ad", o.type(), o.nativeId())).filter(DirectoryReach::supports).forEach(who -> {
            DirectoryReach.Answer a = reach.of(who, facts, loaded.context(), Work.atMost(5_000_000));
            List<String> out = new ArrayList<>(List.of(who.nativeId(), "" + a.groups(), "" + a.undecided(), ids(a.undecidedGroups()),
                    a.causes().stream().map(DirectoryReach.Cause::reason).map(Reason::code).distinct().sorted().collect(Collectors.joining(","))));
            a.lines().forEach(l -> out.addAll(List.of(l.group().nativeId(), l.how().name(), "" + l.confirmed(), ids(l.through()))));
            System.out.println(String.join("\t", out));
        });
    }

    private static String ids(List<EntityRef> refs) {
        return refs.stream().map(EntityRef::nativeId).collect(Collectors.joining(","));
    }
}

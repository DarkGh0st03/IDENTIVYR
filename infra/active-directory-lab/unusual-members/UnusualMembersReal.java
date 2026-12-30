package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.app.readplane.connector.Attempts;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.Delivery;
import io.identivyr.connector.spi.DiscoveryRunner;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunStart;
import io.identivyr.observation.SourceSystemKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Unusual members against the laboratory's domain controller: a group in itself, two groups in each other, and members with every
 * kind of character in their name, inside and outside the subtree that is read. The real connector runs as the discovery identity,
 * as a real run does, and every membership is compared with what the controller stores. Driven by unusual-members.sh.
 *
 * <p>args: connector.properties, the password file, and the memberships of the controller, "group-guid member-guid" for each line
 */
public final class UnusualMembersReal {

    public static void main(String[] args) throws Exception {
        Properties lab = new Properties();
        try (var in = Files.newBufferedReader(Path.of(args[0]))) {
            lab.load(in);
        }
        String domain = lab.getProperty("base-dns").substring(lab.getProperty("base-dns").indexOf("dc="));
        SourceSystemKey source = new SourceSystemKey("ad");
        ConnectorInstanceId instance = new ConnectorInstanceId("ad-lab");
        ConnectorConfiguration configuration = new ConnectorConfiguration(instance, source, Map.of("host", lab.getProperty("host"),
                "user", lab.getProperty("user"), "ca-file", lab.getProperty("ca-file"), "domain-sid", lab.getProperty("domain-sid"),
                "base-dns", "ou=idv-unusual," + domain));
        Directory.Factory directories = JndiDirectory.factory(configuration, Path.of(args[1]));
        Set<String> seen = new TreeSet<>();
        RunCompletion run = new DiscoveryRunner(Clock.systemUTC(), 500, Duration.ofMinutes(5)).runFull(
                new ActiveDirectoryConnector(configuration, Clock.systemUTC(), directories), instance, source, new Delivery() {
                    @Override
                    public void start(RunStart start) {
                    }

                    @Override
                    public void batch(ObservationBatch batch) {
                        batch.relationships().stream().filter(r -> r.type().value().equals("ad.member-of"))
                                .forEach(r -> seen.add(r.to().nativeId() + " " + r.from().nativeId()));
                    }

                    @Override
                    public void complete(RunCompletion completion) {
                    }
                });
        Set<String> stored = new TreeSet<>(Files.readAllLines(Path.of(args[2])));
        Set<String> inItself = stored.stream().filter(l -> l.split(" ")[0].equals(l.split(" ")[1])).collect(Collectors.toCollection(TreeSet::new));
        Set<String> expected = new TreeSet<>(stored);
        expected.removeAll(inItself);
        List<String> problems = run.problems().stream().map(p -> p.code() + " " + p.locator().map(Object::toString).orElse("")).toList();
        System.out.println("outcome " + run.outcome() + ", stored " + stored.size() + ", in itself " + inItself.size() + ", read " + seen.size() + ", problems " + problems);
        String elsewhere;
        try (Directory directory = directories.open(new Attempts(Clock.systemUTC(), Instant.MAX, List.of()))) {
            elsewhere = directory.read("CN=x,DC=other,DC=example", List.of("objectGUID")).isPresent() ? "an entry" : "nothing";
        } catch (Directory.DirectoryException e) {
            elsewhere = e.errorClass() + " " + e.code();
        }
        System.out.println("a name of another domain is answered with: " + elsewhere);
        boolean right = seen.equals(expected) && inItself.size() == 1 && run.coverage().stream().allMatch(c -> c.status() == CoverageStatus.COMPLETE)
                && problems.equals(List.of("active-directory.member-of-itself ldap:objectGUID=" + inItself.iterator().next().split(" ")[0]));
        System.out.println("RESULT: " + (right ? "every membership is as the controller stores it" : "disagreement"));
        System.exit(right ? 0 : 1);
    }
}

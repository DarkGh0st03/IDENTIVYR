package io.identivyr.app.approvalauthority;

import io.identivyr.app.approvalauthority.channel.ChannelProperties;
import io.identivyr.app.approvalauthority.operation.AuthorityProperties;
import io.identivyr.app.approvalauthority.operation.AuthorityProperties.ExecutionTarget;
import io.identivyr.app.approvalauthority.web.WebProperties;
import io.identivyr.platform.security.requests.RequestLimitsConfiguration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName.Form;
import org.springframework.boot.context.properties.source.ConfigurationPropertySource;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.ConfigurationPropertyState;
import org.springframework.boot.context.properties.source.IterableConfigurationPropertySource;
import org.springframework.core.env.Environment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

/**
 * The names of the authority's settings. Spring ignores a name that it does not know: a protection written under a
 * misspelt name would be missing, and nobody would be told. Here it stops the start.
 */
final class AuthoritySettings {

    private static final ConfigurationPropertyName ROOT = ConfigurationPropertyName.of("identivyr");
    private static final ConfigurationPropertyName AUTHORITY = ROOT.append("authority");
    /** Replaced by {@code people}. */
    private static final ConfigurationPropertyName REMOVED = AUTHORITY.append("same-person");

    private static final Set<ConfigurationPropertyName> GROUPS = Set.of(AUTHORITY.append("web"), AUTHORITY.append("channel"));
    /** Read by {@code IdentityProviderChannelConfiguration}, in the core too. */
    private static final Set<ConfigurationPropertyName> IDENTITY_PROVIDER =
            Set.of(ROOT.append("identity-provider.ca-file"), ROOT.append("identity-provider.plain-http"));

    /** Every setting as Spring's uniform name, with {@code #} for a position: {@code targets.#.clusteruid}. */
    private static final Set<String> NAMES = Stream.of(names("", AuthorityProperties.class), names("targets.#.", ExecutionTarget.class),
            names("web.", WebProperties.class), names("channel.", ChannelProperties.class), Stream.of("protectednamespaces.#", "people.#", "people.#.#"))
            .flatMap(s -> s).collect(Collectors.toUnmodifiableSet());

    /** The settings whose name has more than one word, as variables: {@code TARGETS_#_CLUSTER_UID}. */
    private static final Set<String> DASHED = Stream.of(dashed("", AuthorityProperties.class), dashed("TARGETS_#_", ExecutionTarget.class),
            dashed("WEB_", WebProperties.class), dashed("CHANNEL_", ChannelProperties.class), Stream.of("PROTECTED_NAMESPACES_#"))
            .flatMap(s -> s).collect(Collectors.toUnmodifiableSet());

    private static final String VARIABLE = "IDENTIVYR_AUTHORITY_";
    private static final String LIST = VARIABLE + "PROTECTED_?NAMESPACES(_\\d+)?";
    /** The core's variables for reaching the authority. In an environment that both share they say nothing to the authority. */
    private static final Set<String> OF_THE_CORE = Set.of("ENDPOINT", "CLIENT_KEYSTORE", "CLIENT_TRUSTSTORE", "PAGE");
    /** Other variables of the product begin with IDENTIVYR_ too; none of them protects anything. */
    private static final Pattern MISPLACED = Pattern.compile("IDENTIVYR.*PROTECT.*");

    private AuthoritySettings() {
    }

    /** @throws IllegalStateException naming the setting, never its value */
    static void requireKnown(Environment environment) {
        for (ConfigurationPropertySource source : ConfigurationPropertySources.get(environment)) {
            if (source.getConfigurationProperty(REMOVED) != null || source.containsDescendantOf(REMOVED) == ConfigurationPropertyState.PRESENT) {
                throw new IllegalStateException(REMOVED + " no longer exists: declare every person under identivyr.authority.people");
            }
            if (source.getUnderlyingSource() instanceof SystemEnvironmentPropertySource variables) {
                requireKnownVariables(List.of(variables.getPropertyNames()));
            } else if (source instanceof IterableConfigurationPropertySource all) {
                all.stream().filter(name -> unknown(name) && !emptyGroup(name, all)).findFirst().ifPresent(AuthoritySettings::refuse);
            }
        }
    }

    private static boolean unknown(ConfigurationPropertyName name) {
        if (AUTHORITY.isAncestorOf(name)) {
            return !NAMES.contains(IntStream.range(AUTHORITY.getNumberOfElements(), name.getNumberOfElements())
                    .mapToObj(i -> name.isNumericIndex(i) ? "#" : name.getElement(i, Form.UNIFORM)).collect(Collectors.joining(".")));
        }
        // One level too high, a setting of the authority would be ignored as well. The only others are the measures, the channel to Keycloak and the limits.
        return ROOT.isAncestorOf(name) && !name.equals(AUTHORITY) && !name.getElement(1, Form.UNIFORM).equals("metrics")
                && !IDENTITY_PROVIDER.contains(name) && !RequestLimitsConfiguration.SETTINGS.contains(name);
    }

    /** {@code web:} with nothing below it. A text in its place is not a setting. */
    private static boolean emptyGroup(ConfigurationPropertyName name, ConfigurationPropertySource source) {
        return GROUPS.contains(name) && String.valueOf(source.getConfigurationProperty(name).getValue()).isBlank();
    }

    private static void requireKnownVariables(List<String> variables) {
        for (String variable : variables) {
            String name = variable.toUpperCase(Locale.ROOT);
            if (name.startsWith(VARIABLE) ? !known(variable) : MISPLACED.matcher(name).matches()) {
                refuse(variable);
            }
        }
        // Spring reads PROTECTED_NAMESPACES, or its positions from 0 up to the first that is missing, and says nothing of the rest.
        List<String> list = variables.stream().filter(v -> v.toUpperCase(Locale.ROOT).matches(LIST)).toList();
        if (!list.isEmpty() && !(list.size() == 1 && !list.getFirst().matches(".*_\\d+"))) {
            String name = list.getFirst().replaceFirst("_\\d+$", "");
            if (!IntStream.range(0, list.size()).allMatch(i -> list.contains(name + "_" + i))) {
                throw new IllegalStateException(name + " must be one variable, or variables numbered from 0 without a gap: the others would be ignored");
            }
        }
    }

    /** Spring reads MAXATTEMPTS in any case, and MAX_ATTEMPTS in capitals only. */
    private static boolean known(String name) {
        String variable = name.substring(VARIABLE.length());
        if (OF_THE_CORE.contains(variable)) {
            return true;
        }
        String positions = variable.replaceAll("(?<=_)\\d+(?=_|$)", "#");
        return NAMES.stream().map(n -> n.replace('.', '_')).anyMatch(positions::equalsIgnoreCase) || name.startsWith(VARIABLE) && DASHED.contains(positions);
    }

    private static void refuse(Object name) {
        throw new IllegalStateException("unknown setting " + name + ". Correct its name or its place, or remove it");
    }

    private static Stream<String> names(String prefix, Class<? extends Record> settings) {
        return Arrays.stream(settings.getRecordComponents()).map(c -> prefix + c.getName().toLowerCase(Locale.ROOT));
    }

    private static Stream<String> dashed(String prefix, Class<? extends Record> settings) {
        return Arrays.stream(settings.getRecordComponents())
                .map(c -> prefix + c.getName().replaceAll("(?=[A-Z])", "_").toUpperCase(Locale.ROOT));
    }
}

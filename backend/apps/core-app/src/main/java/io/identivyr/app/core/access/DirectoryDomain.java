package io.identivyr.app.core.access;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Work;
import io.identivyr.access.directory.DirectoryFacts;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.access.directory.DirectoryReach;
import io.identivyr.access.directory.DirectorySubjects;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.AccessQuestion.PersonAccount;
import io.identivyr.app.core.access.AccessRefusal.Kind;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.identity.IdentityId;
import io.identivyr.identity.PrincipalRef;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;

/**
 * Active Directory group membership in the read API (M2-8, ADR-050): is an account or a group a member of a group, directly
 * or through others? The only domain that can be asked about a person (OD-11): about the one account of the source that is
 * associated with the person, if that association is {@code definitiveCurrent()} (ADR-043 §6).
 */
final class DirectoryDomain implements AccessDomain {

    static final List<String> ACCOUNT_TYPES = List.of("ad.user", "ad.computer", "ad.group", "ad.foreign-security-principal", "ad.contact");
    static final String GROUP = "ad.group";

    static final List<String> LIMITS = List.of(
            "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
            "one domain: members and groups of other domains, trusts and SID history are not evaluated",
            "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
            "a disabled account is still a member",
            "groups that nobody maintains, such as Authenticated Users, are not evaluated",
            "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
            "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known");

    /** Ways to another identity in a directory that nobody looks for: said to whoever asks for chains, and with every list of groups. */
    static final String NOT_SOUGHT = "delegations, the access control lists of directory objects, the reset of a password, the writing of member, "
            + "or Kerberos delegation";
    static final List<String> REACH_LIMITS = Stream.concat(Stream.of(
            "a list of groups says nothing about what they permit, in the directory or elsewhere: no permission given to a group is observed here",
            "what the account could give itself or take is not looked for: " + NOT_SOUGHT,
            "for each group one way is given, the shortest with the best evidence: taking it away can leave another",
            "a group that is not on a line does not have the account as a member only if it is not among the undecided ones"),
            LIMITS.stream().filter(l -> !l.startsWith("a person ") && !l.startsWith("a question about a person"))).toList();
    private static final Set<String> REACH_TYPES = Set.of("ad.user", "ad.computer", GROUP);

    private final DirectoryReach reach = new DirectoryReach();

    @Override
    public String name() {
        return DirectoryMembershipEvaluator.NAME;
    }

    @Override
    public String connectorType() {
        return "active-directory";
    }

    @Override
    public List<String> limits() {
        return LIMITS;
    }

    @Override
    public Map<String, Object> capabilities() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domain", name());
        out.put("evaluator", DirectoryMembershipEvaluator.NAME);
        out.put("evaluatorVersion", DirectoryMembershipEvaluator.VERSION);
        out.put("inverseEvaluator", DirectoryMembershipEvaluator.NAME);
        out.put("inverseEvaluatorVersion", DirectoryMembershipEvaluator.VERSION);
        out.put("layer", "L1");
        out.put("questions", List.of("forward", "inverse"));
        out.put("outcomes", List.of("CONFIRMED", "DENIED", "UNKNOWN"));
        out.put("inverseOutcomes", List.of("CONFIRMED", "DENIED", "UNKNOWN"));
        out.put("steps", List.of());
        Map<String, Object> subjects = new LinkedHashMap<>();
        subjects.put("kinds", List.of("account", "person"));
        subjects.put("person", "definitive-current-association-only");
        subjects.put("accountTypes", ACCOUNT_TYPES);
        out.put("subjects", subjects);
        out.put("actions", Map.of(GROUP, List.of(DirectoryMembershipEvaluator.MEMBER.name())));
        out.put("hypotheses", List.of());
        out.put("assumptions", new TreeMap<>(DirectoryMembershipEvaluator.DOMAIN));
        out.put("unmodelledPaths", List.of("other-domains", "sid-history", "computed-groups", "permissions-on-directory-objects"));
        out.put("limits", limits());
        return out;
    }

    @Override
    public AccessQuestion read(String source, JsonNode question) {
        JsonNode subject = QuestionReader.object(question, "subject", true);
        String kind = QuestionReader.text(subject, "kind");
        Map<String, Object> who = new LinkedHashMap<>();
        who.put("kind", kind);
        boolean person = "person".equals(kind);
        if (person) {
            QuestionReader.only(subject, "a person", Set.of("kind", "identityId"));
            String identity = QuestionReader.text(subject, "identityId");
            if (!IdentityId.isWellFormed(identity)) {
                throw AccessRefusal.question("invalid-question", "a person is named by the identityId of the identity API");
            }
            who.put("identityId", identity);
        } else if ("account".equals(kind)) {
            QuestionReader.only(subject, "an account", Set.of("kind", "type", "nativeId"));
            who.put("type", QuestionReader.text(subject, "type"));
            who.put("nativeId", QuestionReader.text(subject, "nativeId"));
        } else {
            throw AccessRefusal.question("invalid-question", "the kind of a subject is account or person");
        }
        String group = group(question);
        JsonNode hypotheses = QuestionReader.object(question, "hypotheses", false);
        if (hypotheses != null && !hypotheses.isEmpty()) {
            throw AccessRefusal.question("unknown-field", "a question of this domain has no hypotheses");
        }
        // A person's account is not known yet: the group, which the caller named, is checked with itself in its place.
        AccessQuery query = person ? query(source, GROUP, group, group)
                : query(source, (String) who.get("type"), (String) who.get("nativeId"), group);
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.FORMAT);
        normalised.put("domain", name());
        normalised.put("source", source);
        normalised.put("subject", who);
        normalised.put("request", request(group));
        normalised.put("hypotheses", Map.of());
        if (!person) {
            return new AccessQuestion(this, source, connectorType(), Optional.empty(), normalised, (loaded, work) -> new Answer(evaluate(source, query, loaded), null, null));
        }
        return new AccessQuestion(this, source, connectorType(), Optional.empty(), normalised, true, (loaded, identities, maxWork) -> {
            PersonAccount account = account(source, (String) who.get("identityId"), identities);
            return new Answer(evaluate(source, query(source, account.account().type(), account.account().nativeId(), group), loaded), account, null);
        });
    }

    @Override
    public InverseQuestion readInverse(String source, JsonNode question) {
        String group = group(question);
        AccessQuery query = query(source, GROUP, group, group);
        return InverseQuestion.of(this, source, Optional.empty(), request(group), (loaded, maxWork) -> {
            SourceState state = configured(source, loaded);
            return new InverseQuestion.Answer(new InverseEvaluator<>(DirectoryMembershipEvaluator.of(state), new DirectorySubjects(state, loaded.context()),
                    InverseEvaluator.MAX_CANDIDATES, maxWork)
                    .whoCan(query.action(), query.resource(), facts(source, loaded)), DirectoryMembershipEvaluator.provenance(loaded.context(), source));
        });
    }

    @Override
    public boolean answersMembershipReach() {
        return true;
    }

    /** About an account or a group, never about a person: which account of a person is meant would be a second answer in the first. */
    @Override
    public ReachQuestion readReach(String source, JsonNode question) {
        JsonNode subject = QuestionReader.object(question, "subject", true);
        String kind = QuestionReader.text(subject, "kind");
        if ("person".equals(kind)) {
            throw AccessRefusal.question("person-not-supported", "a list is about one account: ask about each account of the person");
        }
        if (!"account".equals(kind)) {
            throw AccessRefusal.question("invalid-question", "the kind of a subject is account");
        }
        QuestionReader.only(subject, "an account", Set.of("kind", "type", "nativeId"));
        String type = QuestionReader.text(subject, "type");
        String id = QuestionReader.text(subject, "nativeId");
        if (type != null && ACCOUNT_TYPES.contains(type) && !REACH_TYPES.contains(type)) {
            throw AccessRefusal.question("subject-not-supported", "only an account, a computer or a group of the directory can be asked about");
        }
        query(source, type, id, "00000000-0000-0000-0000-000000000000");
        if (QuestionReader.text(question, "within") != null) {
            throw AccessRefusal.question("invalid-question", "within is null: a group can be asked about only with the whole directory that is read");
        }
        Map<String, Object> who = new LinkedHashMap<>();
        who.put("kind", kind);
        who.put("type", type);
        who.put("nativeId", id);
        return ReachQuestion.of(this, source, Optional.empty(), who, null, (loaded, maxWork) -> {
            configured(source, loaded);
            return new MembershipReachAnswer(reach.of(new EntityRef(source, type, id), facts(source, loaded), loaded.context(), Work.atMost(maxWork)),
                    DirectoryReach.provenance(loaded.context(), source));
        });
    }

    @Override
    public StepsQuestion readSteps(String source, JsonNode question) {
        throw AccessRefusal.question("steps-not-supported", "whom an account could become is not evaluated in a directory: nobody looks for " + NOT_SOUGHT);
    }

    private static String group(JsonNode question) {
        JsonNode asked = QuestionReader.object(question, "request", true);
        QuestionReader.only(asked, "a request", Set.of("action", "type", "nativeId"));
        String group = QuestionReader.text(asked, "nativeId");
        if (!DirectoryMembershipEvaluator.MEMBER.name().equals(QuestionReader.text(asked, "action"))
                || !GROUP.equals(QuestionReader.text(asked, "type"))) {
            throw AccessRefusal.question("invalid-question", "the only action is member, of an " + GROUP);
        }
        return group;
    }

    private static Map<String, Object> request(String group) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("action", DirectoryMembershipEvaluator.MEMBER.name());
        request.put("type", GROUP);
        request.put("nativeId", group);
        return request;
    }

    private static AccessQuery query(String source, String type, String nativeId, String group) {
        try {
            return DirectoryMembershipEvaluator.query(new EntityRef(source, type, nativeId), new EntityRef(source, GROUP, group));
        } catch (IllegalArgumentException | NullPointerException e) {
            throw AccessRefusal.question("invalid-question", "accounts and groups are named by type and objectGUID, in lower case");
        }
    }

    private static AccessResult evaluate(String source, AccessQuery query, Loaded loaded) {
        return DirectoryMembershipEvaluator.of(configured(source, loaded)).evaluate(query, facts(source, loaded),
                DirectoryMembershipEvaluator.provenance(loaded.context(), source));
    }

    private static DirectoryFacts facts(String source, Loaded loaded) {
        return facts(loaded.sources().get(source));
    }

    /** What the evaluators of a directory read: every type. */
    static DirectoryFacts facts(SourceFacts loaded) {
        SourceFacts s = loaded.whole();
        return new DirectoryFacts(s.state(), s.objects(), s.relationships(), s.coverage());
    }

    private static SourceState configured(String source, Loaded loaded) {
        SourceState state = loaded.sources().get(source).state();
        if (state.configuredBoundary().isEmpty()) {
            // Without its subtrees nobody can say which lists should have been read.
            throw new AccessRefusal(Kind.QUESTION, "source-not-configured", "the source is no longer configured: its data support no answer", true);
        }
        return state;
    }

    /**
     * The one account to ask about. Every account of the source that any evidence links to the person counts, also a
     * candidate or one of several claimants: with two of them, an answer about one would pass for an answer about the person.
     */
    static PersonAccount account(String source, String identity, CorrelationResult identities) {
        if (identities.identities().stream().noneMatch(i -> i.identityId().equals(identity))) {
            throw notAssociated("no person with this identityId is known");
        }
        List<PrincipalResult> linked = identities.principals().stream().filter(p -> p.ref().source().equals(source))
                .filter(p -> identity.equals(p.association().identityId())
                        || p.association().candidates().stream().anyMatch(c -> c.identityId().equals(identity)))
                .toList();
        if (linked.isEmpty()) {
            throw notAssociated("no account of the source is associated with the person");
        }
        if (linked.size() > 1) {
            throw notAssociated("more than one account of the source may belong to the person: ask about each account");
        }
        PrincipalResult only = linked.getFirst();
        if (!only.association().definitiveCurrent()) {
            throw notAssociated("the association of the account with the person is not confirmed by current evidence");
        }
        PrincipalRef ref = only.ref();
        return new PersonAccount(identity, new EntityRef(ref.source(), ref.type(), ref.nativeId()), only.association(),
                identities.context().evaluationContextDigest());
    }

    private static AccessRefusal notAssociated(String why) {
        return new AccessRefusal(Kind.QUESTION, "person-not-associated", why, true);
    }
}

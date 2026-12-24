# M2: the three domains, compared with their own systems

Written by `m2_report.py`. Do not edit.

## Gates

| Gate |  | Evidence |
| --- | --- | --- |
| One commit | met | bc512bcda29f3a80462585a6b71d19d0497f77a8 |
| 1. Kubernetes: no wrong answer, 50,000 decided | met | 59,542 and 59,542 decided, 0 wrong |
| 2. Kubernetes: a fault in the evaluator is noticed | met | 9 of 9 |
| 2. Kubernetes: a fault in the connector is noticed | met | 11 of 11 |
| 5. Kubernetes: the same seed gives the same questions and answers | met | 1 repeated |
| 1. Kubernetes potential: no wrong answer | met | 3,000 and 3,000 decided, 0 wrong |
| 2. Kubernetes potential: a fault in the evaluator is noticed | met | 10 of 10 |
| 5. Kubernetes potential: the same seed gives the same questions and answers | met | 1 repeated |
| 1. PostgreSQL: no wrong answer, 50,000 decided | met | 779,381 decided, 0 wrong |
| 2. PostgreSQL: a fault in the evaluator is noticed | met | 9 of 9 |
| 2. PostgreSQL: a fault in the connector is noticed | met | 7 of 7 |
| 5. PostgreSQL: the same seed gives the same questions and answers | met | 1 repeated |
| 1. PostgreSQL potential: no wrong answer | met | 397,742 decided, 0 wrong |
| 2. PostgreSQL potential: a fault in the evaluator is noticed | met | 10 of 10 |
| 5. PostgreSQL potential: the same seed gives the same questions and answers | met | 1 repeated |
| 1. PostgreSQL rows: no wrong answer | met | 67,265 decided, 0 wrong |
| 2. PostgreSQL rows: a fault in the evaluator is noticed | met | 11 of 11 |
| 2. PostgreSQL rows: a fault in the connector is noticed | met | 7 of 7 |
| 5. PostgreSQL rows: the same seed gives the same questions and answers | met | 1 repeated |
| 1. Active Directory: no wrong answer | met | 89,200 and 2,556 and 88,506 and 88,952 and 88,952 and 2,554 and 2,555 decided, 0 wrong |
| 2. Active Directory: a fault in the evaluator is noticed | met | 4 of 4 |
| 2. Active Directory: a fault in the connector is noticed | met | 4 of 4 |
| 5. Active Directory: the same seed gives the same questions and answers | met | 7 repeated |

## Questions and answers

Shares are of all answers. A question that no request can make is counted apart and is no agreement.

| Domain | Target | Seed | Asked | No request | Refused | CONFIRMED | DENIED | POTENTIAL | UNKNOWN | Wrong |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Kubernetes | kube-apiserver v1.36.8 | 20261223 | 95,224 | 7,191 | 0 | 9,012 (10.2 %) | 57,587 (65.4 %) | 0 (0.0 %) | 21,434 (24.3 %) | 0 |
| Kubernetes | kube-apiserver v1.37.0 | 20261223 | 95,224 | 7,191 | 0 | 9,012 (10.2 %) | 57,587 (65.4 %) | 0 (0.0 %) | 21,434 (24.3 %) | 0 |
| Kubernetes potential | kube-apiserver v1.36.8 | 20261223 | 3,000 | 0 | 0 | 198 (6.6 %) | 2,643 (88.1 %) | 159 (5.3 %) | 0 (0.0 %) | 0 |
| Kubernetes potential | kube-apiserver v1.37.0 | 20261223 | 3,000 | 0 | 0 | 198 (6.6 %) | 2,643 (88.1 %) | 159 (5.3 %) | 0 (0.0 %) | 0 |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | 20261223 | 1,698,654 | 603,033 | 0 | 231,936 (21.2 %) | 547,445 (50.0 %) | 0 (0.0 %) | 316,240 (28.9 %) | 0 |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | 20261223 | 510,812 | 0 | 0 | 115,053 (22.5 %) | 269,015 (52.7 %) | 13,674 (2.7 %) | 113,070 (22.1 %) | 0 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | 20261223 | 134,624 | 23,609 | 0 | 8,491 (7.6 %) | 58,774 (52.9 %) | 0 (0.0 %) | 43,750 (39.4 %) | 0 |
| Active Directory | Samba 4 (not Windows), complete | 20261223 | 89,200 | 0 | 0 | 2,358 (2.6 %) | 86,842 (97.4 %) | 0 (0.0 %) | 0 (0.0 %) | 0 |
| Active Directory | Samba 4 (not Windows), concurrent-change | 20261223 | 89,200 | 0 | 0 | 2,556 (2.9 %) | 0 (0.0 %) | 0 (0.0 %) | 86,644 (97.1 %) | 0 |
| Active Directory | Samba 4 (not Windows), foreign-member | 20261223 | 89,200 | 0 | 0 | 2,556 (2.9 %) | 85,950 (96.4 %) | 0 (0.0 %) | 694 (0.8 %) | 0 |
| Active Directory | Samba 4 (not Windows), group-outside-the-subtree | 20261223 | 89,200 | 0 | 0 | 2,556 (2.9 %) | 86,396 (96.9 %) | 0 (0.0 %) | 248 (0.3 %) | 0 |
| Active Directory | Samba 4 (not Windows), readable-again | 20261223 | 89,200 | 0 | 0 | 2,556 (2.9 %) | 86,396 (96.9 %) | 0 (0.0 %) | 248 (0.3 %) | 0 |
| Active Directory | Samba 4 (not Windows), unlistable-container | 20261223 | 89,000 | 0 | 0 | 2,554 (2.9 %) | 0 (0.0 %) | 0 (0.0 %) | 86,446 (97.1 %) | 0 |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | 20261223 | 89,200 | 0 | 0 | 2,555 (2.9 %) | 0 (0.0 %) | 0 (0.0 %) | 86,645 (97.1 %) | 0 |

## The whole way

Answers that went through the discovery, the store, the projection and the loader.

| Domain | Target | Samples | Questions | Also |
| --- | --- | --- | --- | --- |
| Kubernetes | kube-apiserver v1.36.8 | 20 | 1,924 | real requests: 40,041 |
| Kubernetes | kube-apiserver v1.37.0 | 20 | 1,924 | real requests: 40,041 |
| Kubernetes potential | kube-apiserver v1.36.8 | 0 | 0 | real requests: 81,563; POTENTIAL as an account that does not exist: 9 |
| Kubernetes potential | kube-apiserver v1.37.0 | 0 | 0 | real requests: 85,163; POTENTIAL as an account that does not exist: 9 |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | 60 | 510,117 | statements run: 31,474; about a column that does not exist, counted as no request: 141,790 |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | 0 | 0 | steps tried: 243,900; steps made: 27,802; statements run after a step: 1,621 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | 60 | 40,448 | asked again with knowledge taken away: 134,624 |
| Active Directory | Samba 4 (not Windows), complete | 1 | 89,200 | equal to tokenGroups: 43,582; uncertain: 0 |
| Active Directory | Samba 4 (not Windows), concurrent-change | 1 | 89,200 | equal to tokenGroups: 1,858; uncertain: 2,556 |
| Active Directory | Samba 4 (not Windows), foreign-member | 1 | 89,200 | equal to tokenGroups: 43,288; uncertain: 198 |
| Active Directory | Samba 4 (not Windows), group-outside-the-subtree | 1 | 89,200 | equal to tokenGroups: 43,534; uncertain: 198 |
| Active Directory | Samba 4 (not Windows), readable-again | 1 | 89,200 | equal to tokenGroups: 43,534; uncertain: 198 |
| Active Directory | Samba 4 (not Windows), unlistable-container | 1 | 89,000 | equal to tokenGroups: 1,856; uncertain: 2,554 |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | 1 | 89,200 | equal to tokenGroups: 1,857; uncertain: 2,533 |

## UNKNOWN, by reason and partition

An answer with several reasons, or with one in several places, is counted under each of them.

| Domain | Target | Reason | Times | Where |
| --- | --- | --- | --- | --- |
| Kubernetes | kube-apiserver v1.36.8 | `user-groups-not-observed` | 11,964 | cluster 3,753, namespace:diff-a 3,747, namespace:diff-b 2,452, namespace:diff-c 1,484, namespace:x 338, namespace:y 190 |
| Kubernetes | kube-apiserver v1.36.8 | `coverage-not-reported` | 7,586 | namespace:diff-b 4,407, namespace:x 1,924, namespace:y 1,255 |
| Kubernetes | kube-apiserver v1.36.8 | `out-of-domain` | 3,010 | namespace:diff-a 974, cluster 952, namespace:diff-b 570, namespace:diff-c 398, namespace:x 64, namespace:y 52 |
| Kubernetes | kube-apiserver v1.36.8 | `request-name-not-given` | 104 | namespace:diff-a 51, namespace:diff-b 42, cluster 7, namespace:diff-c 4 |
| Kubernetes | kube-apiserver v1.36.8 | `name-not-known-when-authorized` | 25 | namespace:diff-a 17, namespace:diff-b 8 |
| Kubernetes | kube-apiserver v1.37.0 | `user-groups-not-observed` | 11,964 | cluster 3,753, namespace:diff-a 3,747, namespace:diff-b 2,452, namespace:diff-c 1,484, namespace:x 338, namespace:y 190 |
| Kubernetes | kube-apiserver v1.37.0 | `coverage-not-reported` | 7,586 | namespace:diff-b 4,407, namespace:x 1,924, namespace:y 1,255 |
| Kubernetes | kube-apiserver v1.37.0 | `out-of-domain` | 3,010 | namespace:diff-a 974, cluster 952, namespace:diff-b 570, namespace:diff-c 398, namespace:x 64, namespace:y 52 |
| Kubernetes | kube-apiserver v1.37.0 | `request-name-not-given` | 104 | namespace:diff-a 51, namespace:diff-b 42, cluster 7, namespace:diff-c 4 |
| Kubernetes | kube-apiserver v1.37.0 | `name-not-known-when-authorized` | 25 | namespace:diff-a 17, namespace:diff-b 8 |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | `coverage-complete-not-eligible` | 208,682 | schema:idv_diff_b.public 30,872, schema:idv_diff_b.s 30,055, schema:idv_diff_b.t 29,599, schema:idv_diff_a.s 29,152, schema:idv_diff_a.public 27,693, schema:idv_diff_a.t 27,515, 3 more |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | `object-not-observed` | 198,710 | schema:idv_diff_b.t 64,201, schema:idv_diff_a.t 60,217, schema:idv_diff_b.public 21,475, schema:idv_diff_b.s 18,754, schema:idv_diff_a.public 15,463, schema:idv_diff_a.s 14,490, 2 more |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | `coverage-not-reported` | 106,226 | schema:idv_diff_b.t 54,440, schema:idv_diff_a.t 51,786 |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | `coverage-failed` | 92,484 | schema:idv_diff_b.public 21,475, schema:idv_diff_b.s 18,754, schema:idv_diff_a.public 15,463, schema:idv_diff_a.s 14,490, schema:idv_diff_b.t 9,761, schema:idv_diff_a.t 8,431, 2 more |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | `columns-not-observed` | 24,105 | schema:idv_diff_a.s 4,761, schema:idv_diff_b.public 4,677, schema:idv_diff_a.public 4,656, schema:idv_diff_b.s 4,221, schema:idv_diff_a.t 2,964, schema:idv_diff_b.t 2,826 |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | `object-not-observed` | 80,772 | schema:idv_diff_a.t 28,454, schema:idv_diff_b.t 26,562, schema:idv_diff_b.public 7,034, schema:idv_diff_b.s 6,546, schema:idv_diff_a.public 5,771, schema:idv_diff_a.s 4,605, 2 more |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | `coverage-complete-not-eligible` | 76,037 | schema:idv_diff_b.t 11,866, schema:idv_diff_a.t 11,620, cluster 11,360, schema:idv_diff_b.s 10,088, schema:idv_diff_b.public 9,714, schema:idv_diff_a.public 9,651, 3 more |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | `coverage-not-reported` | 46,670 | schema:idv_diff_a.t 24,412, schema:idv_diff_b.t 22,258 |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | `coverage-failed` | 34,102 | schema:idv_diff_b.public 7,034, schema:idv_diff_b.s 6,546, schema:idv_diff_a.public 5,771, schema:idv_diff_a.s 4,605, schema:idv_diff_b.t 4,304, schema:idv_diff_a.t 4,042, 2 more |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | `step-not-decided` | 9,615 | cluster 3,012, schema:idv_diff_a.s 1,640, schema:idv_diff_a.public 1,221, schema:idv_diff_b.s 982, schema:idv_diff_a.t 908, schema:idv_diff_b.t 880, 3 more |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `coverage-complete-not-eligible` | 20,965 | table 6,911, view 3,568, partitioned-table 3,312, materialized-view 2,758, sequence 2,584, foreign-table 1,832 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `object-not-observed` | 20,090 | table 6,496, view 3,372, partitioned-table 3,268, materialized-view 3,169, sequence 2,341, foreign-table 1,444 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `no-such-request` | 12,161 | materialized-view 6,292, sequence 5,869 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `coverage-failed` | 11,270 | table 3,264, view 1,984, partitioned-table 1,760, materialized-view 1,653, sequence 1,573, foreign-table 1,036 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `coverage-not-reported` | 8,820 | table 3,232, materialized-view 1,516, partitioned-table 1,508, view 1,388, sequence 768, foreign-table 408 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `materialized-view-state-not-observed` | 7,662 | materialized-view 7,662 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `view-definition-not-observed` | 4,991 | view 4,991 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `columns-not-observed` | 1,827 | sequence 1,619, view 92, partitioned-table 48, table 44, materialized-view 24 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `policy-not-evaluated` | 904 | table 551, partitioned-table 353 |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `foreign-data-not-observed` | 388 | foreign-table 388 |
| Active Directory | Samba 4 (not Windows), concurrent-change | `coverage-complete-not-eligible` | 220,259 | corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.group 86,644, corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.member-of 86,644, corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.primary-group 46,971 |
| Active Directory | Samba 4 (not Windows), concurrent-change | `member-list-not-observed` | 694 | directory 694 |
| Active Directory | Samba 4 (not Windows), foreign-member | `member-list-not-observed` | 694 | directory 694 |
| Active Directory | Samba 4 (not Windows), group-outside-the-subtree | `member-list-not-observed` | 248 | directory 248 |
| Active Directory | Samba 4 (not Windows), readable-again | `member-list-not-observed` | 248 | directory 248 |
| Active Directory | Samba 4 (not Windows), unlistable-container | `coverage-partial` | 219,465 | corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.group 86,446, corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.member-of 86,446, corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.primary-group 46,573 |
| Active Directory | Samba 4 (not Windows), unlistable-container | `member-list-not-observed` | 249 | directory 249 |
| Active Directory | Samba 4 (not Windows), unlistable-container | `primary-group-not-observed` | 200 | directory 200 |
| Active Directory | Samba 4 (not Windows), unlistable-container | `premise-unknown` | 1 | directory 1 |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | `coverage-complete-not-eligible` | 133,617 | corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.group 86,645, corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.primary-group 46,972 |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | `coverage-partial` | 86,645 | corp-ad/subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test/ad.member-of 86,645 |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | `member-list-not-observed` | 694 | directory 694 |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | `premise-unknown` | 1 | directory 1 |

## Faults put in on purpose

| Domain | Part | Fault | Wrong answers |  |
| --- | --- | --- | --- | --- |
| Active Directory | evaluator | nothing | 0 | nothing, as expected |
| Active Directory | evaluator | primary groups are ignored | 42 | noticed |
| Active Directory | evaluator | only direct memberships | 510 | noticed |
| Active Directory | evaluator | groups are followed for two levels | 248 | noticed |
| Active Directory | evaluator | the members of a group are members of what it contains | 148 | noticed |
| Active Directory | connector | nothing | 0 | nothing, as expected |
| Active Directory | connector | only the first range of a member list is read | 60 | noticed |
| Active Directory | connector | every primary group is Domain Users | 42 | noticed |
| Active Directory | connector | names that differ by a space are one | 2 | noticed |
| Active Directory | connector | groups in groups are not recorded | 1,347 | noticed |
| Kubernetes potential | evaluator | nothing | 0 | nothing, as expected |
| Kubernetes potential | evaluator | ability asked about the account | 13 | noticed |
| Kubernetes potential | evaluator | access asked about the subject | 13 | noticed |
| Kubernetes potential | evaluator | pods created anywhere | 6 | noticed |
| Kubernetes potential | evaluator | account of another namespace | 11 | noticed |
| Kubernetes potential | evaluator | managing accounts is a step | 19 | noticed |
| Kubernetes potential | evaluator | no step by a pod | 6 | noticed |
| Kubernetes potential | evaluator | no step by impersonation | 5 | noticed |
| Kubernetes potential | evaluator | managing pods is a step | 7 | noticed |
| Kubernetes potential | evaluator | impersonation leads to impersonation | 2 | noticed |
| Kubernetes potential | evaluator | no account without a name | 2 | noticed |
| Kubernetes | evaluator | nothing | 0 | nothing, as expected |
| Kubernetes | evaluator | no authenticated group | 326 | noticed |
| Kubernetes | evaluator | no sa namespace group | 37 | noticed |
| Kubernetes | evaluator | sa namespace ignored | 23 | noticed |
| Kubernetes | evaluator | resource grants subresource | 56 | noticed |
| Kubernetes | evaluator | api group ignored | 263 | noticed |
| Kubernetes | evaluator | names ignored | 96 | noticed |
| Kubernetes | evaluator | url prefix without star | 9 | noticed |
| Kubernetes | evaluator | missing name denied | 14 | noticed |
| Kubernetes | evaluator | groups never needed | 2,128 | noticed |
| Kubernetes | connector | nothing | 0 | nothing, as expected |
| Kubernetes | connector | resource names are not recorded | 14 | noticed |
| Kubernetes | connector | the empty resource name is dropped | 5 | noticed |
| Kubernetes | connector | rules that differ in their names only are one | 2 | noticed |
| Kubernetes | connector | rules that differ in their verbs only are one | 8 | noticed |
| Kubernetes | connector | the core API group is dropped | 108 | noticed |
| Kubernetes | connector | URLs are not recorded | 23 | noticed |
| Kubernetes | connector | only the first verb is recorded | 45 | noticed |
| Kubernetes | connector | only the first page of a list is read | 5 | noticed |
| Kubernetes | connector | the namespace of a ServiceAccount is the one of its binding | 11 | noticed |
| Kubernetes | connector | the kind of the role is recorded wrong | 114 | noticed |
| Kubernetes | connector | groups are recorded as users | 60 | noticed |
| PostgreSQL potential | evaluator | nothing | 0 | nothing, as expected |
| PostgreSQL potential | evaluator | SET ROLE by a membership that only inherits | 2,200 | noticed |
| PostgreSQL potential | evaluator | SET ROLE by any membership | 4,418 | noticed |
| PostgreSQL potential | evaluator | no SET ROLE at all | 1,849 | noticed |
| PostgreSQL potential | evaluator | no ADMIN step at all | 240 | noticed |
| PostgreSQL potential | evaluator | ADMIN is not needed | 1,013 | noticed |
| PostgreSQL potential | evaluator | ADMIN the other way | 1,134 | noticed |
| PostgreSQL potential | evaluator | SET is taken for ADMIN | 362 | noticed |
| PostgreSQL potential | evaluator | ADMIN on a superuser may be granted | 42 | noticed |
| PostgreSQL potential | evaluator | a role may act by ADMIN of a role it could switch to | 358 | noticed |
| PostgreSQL potential | evaluator | CONNECT after a switch | 7 | noticed |
| PostgreSQL rows | evaluator | nothing | 0 | nothing, as expected |
| PostgreSQL rows | evaluator | schema-not-required | 49 | noticed |
| PostgreSQL rows | evaluator | login-ignored | 2,536 | noticed |
| PostgreSQL rows | evaluator | connection-limit-ignored | 160 | noticed |
| PostgreSQL rows | evaluator | rls-ignored | 844 | noticed |
| PostgreSQL rows | evaluator | bypass-ignored | 44 | noticed |
| PostgreSQL rows | evaluator | bypass-inherited | 124 | noticed |
| PostgreSQL rows | evaluator | owner-subject-to-rls | 81 | noticed |
| PostgreSQL rows | evaluator | force-ignored | 121 | noticed |
| PostgreSQL rows | evaluator | restrictive-is-enough | 20 | noticed |
| PostgreSQL rows | evaluator | policy-command-ignored | 89 | noticed |
| PostgreSQL rows | evaluator | policy-role-ignored | 100 | noticed |
| PostgreSQL rows | connector | nothing | 0 | nothing, as expected |
| PostgreSQL rows | connector | every role can log in | 2,536 | noticed |
| PostgreSQL rows | connector | no role has a limit of connections | 160 | noticed |
| PostgreSQL rows | connector | BYPASSRLS is not recorded | 53 | noticed |
| PostgreSQL rows | connector | row security is off everywhere | 844 | noticed |
| PostgreSQL rows | connector | FORCE is not recorded | 121 | noticed |
| PostgreSQL rows | connector | every policy is permissive | 20 | noticed |
| PostgreSQL rows | connector | every policy is for SELECT | 80 | noticed |
| PostgreSQL | evaluator | nothing | 0 | nothing, as expected |
| PostgreSQL | evaluator | public-ignored | 9,001 | noticed |
| PostgreSQL | evaluator | inherit-option-ignored | 2,876 | noticed |
| PostgreSQL | evaluator | first-membership-only | 1,421 | noticed |
| PostgreSQL | evaluator | default-acl-ignored | 28,428 | noticed |
| PostgreSQL | evaluator | database-owner-rule-missing | 164 | noticed |
| PostgreSQL | evaluator | superuser-ignored | 12,254 | noticed |
| PostgreSQL | evaluator | read-all-ignored | 1,883 | noticed |
| PostgreSQL | evaluator | column-is-table | 518 | noticed |
| PostgreSQL | evaluator | set-is-inherit | 3,576 | noticed |
| PostgreSQL | connector | nothing | 0 | nothing, as expected |
| PostgreSQL | connector | the INHERIT option is the ADMIN option | 6,334 | noticed |
| PostgreSQL | connector | nobody is a superuser | 13,598 | noticed |
| PostgreSQL | connector | the default privileges of a relation are not recognized | 29,120 | noticed |
| PostgreSQL | connector | only the first privilege of an entry is recorded | 5,492 | noticed |
| PostgreSQL | connector | a column has the number of the next one | 389 | noticed |
| PostgreSQL | connector | the member and the role of a membership are exchanged | 24,896 | noticed |
| PostgreSQL | connector | a relation belongs to the first role | 5,654 | noticed |

## Digests

| Domain | Target | Questions | Answers |
| --- | --- | --- | --- |
| Kubernetes | kube-apiserver v1.36.8 | `36a32a2a01344690` | `04b834eb68d02743` |
| Kubernetes | kube-apiserver v1.37.0 | `36a32a2a01344690` | `04b834eb68d02743` |
| Kubernetes potential | kube-apiserver v1.36.8 | `f1cc76d4daf980d5` | `6d1f7ce44f3d1251` |
| Kubernetes potential | kube-apiserver v1.37.0 | `f1cc76d4daf980d5` | `6d1f7ce44f3d1251` |
| PostgreSQL | PostgreSQL 16, 17, 18, 19 | `8e66b62337f89814` | `b36e79e6bef328df` |
| PostgreSQL potential | PostgreSQL 16, 17, 18, 19 | `c281f8aad7c70456` | `eeb2b64b4925f818` |
| PostgreSQL rows | PostgreSQL 16, 17, 18, 19 | `c9fde968373991f1` | `63475c6d71948616` |
| Active Directory | Samba 4 (not Windows), complete | `f49c607ed42b6b46` | `b411fb1c56fada9c` |
| Active Directory | Samba 4 (not Windows), concurrent-change | `f49c607ed42b6b46` | `bdc2d31b48a8a5ad` |
| Active Directory | Samba 4 (not Windows), foreign-member | `f49c607ed42b6b46` | `d436445c212e0bd8` |
| Active Directory | Samba 4 (not Windows), group-outside-the-subtree | `f49c607ed42b6b46` | `215789223901bb1c` |
| Active Directory | Samba 4 (not Windows), readable-again | `f49c607ed42b6b46` | `215789223901bb1c` |
| Active Directory | Samba 4 (not Windows), unlistable-container | `05d72c749d508555` | `ddb64d323147f082` |
| Active Directory | Samba 4 (not Windows), unreadable-member-list | `f49c607ed42b6b46` | `45de16c232863b8b` |

Feature: pubsec run takes named values from a second Bitwarden project
  pubrules.json's bitwarden block's `also` names another project and the secrets taken from
  it, and no other of its values is read: their ids come from the project's
  identifiers, and each is read by its id. The token in use reads them where it
  sees that project; otherwise one is asked for at the terminal, for this run
  alone, and the command never gets it.

  Background:
    Given a scratch directory
    And the program under test is "pubsec"
    And a repository that reads the project "team", and also "hetzner-token" and "dns-token" from "keys"
    And "team" holds "app-key", and "keys" holds "hetzner-token", "dns-token" and "signing-key"

  Scenario: The named values reach the command beside the project's own, and no other value is read
    When the command runs with a token that sees both projects
    Then it succeeds
    And the command sees "APP_KEY", "HETZNER_TOKEN" and "DNS_TOKEN"
    And the command does not see "SIGNING_KEY"
    And Bitwarden was asked for "hetzner-token" and "dns-token" of "keys", each by its id, and listed only "team"
    And the command sees PUBRULES_SECRETS_PROJECT as "team"

  Scenario: A token that does not see the second project is asked for at the terminal, and not given to the command
    When the command runs with a token that sees only "team", and the token "key-tok" is typed
    Then it succeeds
    And the terminal was asked for a token that may read "keys", and did not show "key-tok"
    And the command sees "APP_KEY", "HETZNER_TOKEN" and "DNS_TOKEN"
    And the command's BWS_ACCESS_TOKEN is the one in use, and "key-tok" is nowhere in its environment

  Scenario: Without a terminal, it says what it lacks
    When the command runs with a token that sees only "team", and no terminal
    Then it fails
    And stderr mentions "can't see the project keys"
    And stderr mentions "there is no terminal to ask"
    And the command did not run

  Scenario Outline: A typed token that does not do is said
    When the command runs with a token that sees only "team", and the token "<typed>" is typed
    Then it fails
    And the terminal says "<why>"
    And the command did not run

    Examples:
      | typed    | why                              |
      |          | no token was given               |
      | team-tok | account can't see the project keys |

  Scenario: A name in both projects is the second's, and is said
    Given "team" also holds "dns-token" as another value
    When the command runs with a token that sees both projects
    Then it succeeds
    And the command sees DNS_TOKEN as the second project's
    And stderr mentions "In both team and keys: 1 secret. keys's are used."

  Scenario: A value of the second project reaches Terraform's maps, with its revision
    Given Terraform takes its secrets as a map of "dns-token"
    When the command runs with a token that sees both projects
    Then it succeeds
    And Terraform's maps hold "dns-token" with its revision

  Scenario Outline: A secret the second project cannot give stops the run
    Given "keys" <holds>
    When the command runs with a token that sees both projects
    Then it fails
    And stderr mentions "<why>"
    And the command did not run

    Examples:
      | holds                                | why                                                   |
      | has no "dns-token"                   | not in keys: dns-token                                |
      | has two secrets named "dns-token"    | more than one secret of keys is named dns-token       |
      | refuses to give "dns-token"          | bws could not read dns-token of project keys          |
      | refuses to list its secrets          | Bitwarden refused to list keys                        |

  Scenario Outline: An also that cannot be used is said
    Given the bitwarden block's also is <given>
    When the command runs with a token that sees both projects
    Then it fails
    And stderr mentions "<why>"
    And the command did not run

    Examples:
      | given                                     | why                            |
      | {"project": "keys"}                       | also is {                      |
      | {"project": "keys", "names": []}          | also is {                      |
      | {"project": "keys", "names": ["a", "a"]}  | also names one value twice     |
      | {"project": "team", "names": ["app-key"]} | already reads                  |

  Scenario: ci-values sends a value of the second project
    Given ci_values names "app-key" and "dns-token", for an environment limited to main
    And the scratch directory is a clone of "o/thing", whose environment "terraform" deploys from main
    When "pubsec ci-values" runs with a token that sees both projects
    Then it succeeds
    And it prints "ok       app-key"
    And it prints "ok       dns-token"
    And it prints "Done: 2 values sent."
    And "gh" was run once, setting the secret PUBSEC_VALUES in the environment "terraform" of "o/thing"

  Scenario: With PUBSEC_VALUES, as in CI, the second project is not read
    Given ci_values names "app-key" and "dns-token", for an environment limited to main
    And PUBSEC_VALUES holds both
    When the command runs with no token
    Then it succeeds
    And Bitwarden was asked for nothing

  Scenario: With no token kept, one is asked for at the terminal, and the command does not get it
    Given the bitwarden block has no also
    When the command runs with no token kept, and the token "team-tok" is typed
    Then it succeeds
    And the terminal was asked 1 time
    And the terminal did not show "team-tok"
    And the command sees "APP_KEY" alone of the secrets, and no BWS_ACCESS_TOKEN

  Scenario: One typed token that sees both projects is asked for once
    When the command runs with no token kept, and the token "both-tok" is typed
    Then it succeeds
    And the terminal was asked 1 time
    And the command sees "APP_KEY", "HETZNER_TOKEN" and "DNS_TOKEN"
    And the command sees no BWS_ACCESS_TOKEN

  Scenario: A typed token that sees only the first project is followed by one that sees the second
    When the command runs with no token kept, and the tokens "team-tok" and "key-tok" are typed
    Then it succeeds
    And the terminal was asked 2 times
    And the command sees "APP_KEY", "HETZNER_TOKEN" and "DNS_TOKEN"
    And the command sees no BWS_ACCESS_TOKEN

  Scenario: With no token kept and none typed, the run stops
    When the command runs with no token kept, and the token "" is typed
    Then it fails
    And the terminal says "no token was given for the project team"
    And the command did not run

  Scenario: A token kept in .env is used, not asked for
    Given the repository's .env holds "BWS_ACCESS_TOKEN=both-tok"
    When the command runs with no token kept, and the token "unused" is typed
    Then it succeeds
    And the terminal was asked 0 times
    And the command sees "APP_KEY", "HETZNER_TOKEN" and "DNS_TOKEN"

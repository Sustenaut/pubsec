Feature: pubsec ci-values sends a workflow's values to its GitHub environment
  One secret holds the values the bitwarden block's ci_values names, so the
  workflow needs no Bitwarden token: pubsec run reads them from it. They go
  only to an environment whose branches are limited, and no value is ever
  printed or on a command line.

  Background:
    Given a scratch directory
    And the program under test is "pubsec"
    And a clone of "o/thing" whose environment "terraform" gets "HCLOUD_TOKEN" and "linear-api-key"
    And Bitwarden holds both, and "other-secret", which is not named

  Scenario: The named values are sent as one secret
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"]}}}
      """
    When I run "pubsec ci-values"
    Then it succeeds
    And the GitHub repository "o/thing" is now:
      """
      {"environments": {"terraform": {"secrets": ["PUBSEC_VALUES"]}}}
      """
    And "gh" was run once, setting the secret PUBSEC_VALUES in the environment "terraform" of "o/thing"
    And no value is printed or on a command line

  Scenario: --check sends nothing, and says it is missing
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"]}}}
      """
    When I run "pubsec ci-values --check"
    Then it fails
    And it prints "MISSING  secret PUBSEC_VALUES in o/thing, environment terraform"
    And nothing was sent

  Scenario: --check passes when it was sent after each value's last change
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"], "secrets": ["PUBSEC_VALUES"]}}}
      """
    # Before any date a replay stands in for GitHub's (from 2000-01-01), as before the real one.
    And Bitwarden changed "HCLOUD_TOKEN" at "1999-12-31T00:00:00Z"
    And Bitwarden changed "linear-api-key" at "1999-12-31T00:00:00Z"
    When I run "pubsec ci-values --check"
    Then it succeeds
    And it prints "sent after each value's last change"
    And nothing was sent

  Scenario: --check names a value that changed since
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"], "secrets": ["PUBSEC_VALUES"]}}}
      """
    And Bitwarden changed "HCLOUD_TOKEN" at "2099-01-01T00:00:00Z"
    When I run "pubsec ci-values --check"
    Then it fails
    And it prints "STALE    HCLOUD_TOKEN changed in Bitwarden"
    And nothing was sent

  Scenario Outline: An environment that does not name its branches is refused
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": <environments>}
      """
    When I run "pubsec ci-values"
    Then it fails
    And stderr mentions "<why>"
    And nothing was sent

    Examples:
      | environments                                  | why                                     |
      | {"terraform": {}}                             | takes any branch                        |
      | {"terraform": {"branches": ["main", "rel*"]}} | takes the branches rel*                 |
      | {"other": {}}                                 | environment terraform could not be read |

  Scenario: Protected branches alone are limited enough
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": "protected"}}}
      """
    When I run "pubsec ci-values"
    Then it succeeds

  Scenario: A value Bitwarden lacks stops it before anything is sent
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"]}}}
      """
    And ci_values also names "gone-secret"
    When I run "pubsec ci-values"
    Then it fails
    And stderr mentions "not in Bitwarden, or empty: gone-secret"
    And nothing was sent

  Scenario: More than a GitHub secret holds is refused
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"]}}}
      """
    And the value of "HCLOUD_TOKEN" is 50000 characters
    When I run "pubsec ci-values"
    Then it fails
    And stderr mentions "over GitHub's 48 KB"
    And nothing was sent

  Scenario: What gh refuses is said
    Given the GitHub repository "o/thing" is:
      """
      {"files": {"README.md": "thing\n"}, "environments": {"terraform": {"branches": ["main"]}}}
      """
    And "gh" exits 1 on "secret set PUBSEC_VALUES *", saying:
      """
      HTTP 403: Resource not accessible by integration
      """
    When I run "pubsec ci-values"
    Then it fails
    And stderr mentions "gh refused the secret PUBSEC_VALUES"

  Scenario Outline: A ci_values that cannot be used is said
    Given ci_values is <given>
    When I run "pubsec ci-values"
    Then it fails
    And stderr mentions "<why>"

    Examples:
      | given                                         | why                         |
      | null                                          | has no ci_values            |
      | {"names": ["a"]}                              | ci_values is {              |
      | {"environment": "t", "names": []}             | ci_values is {              |
      | {"environment": "t", "names": ["a", "a"]}     | names one value twice       |

  Scenario: pubsec run reads the values from PUBSEC_VALUES, with no token and no bws
    Given PUBSEC_VALUES holds what ci-values sends
    When "pubsec run" runs a command that shows its environment, without bws
    Then it succeeds
    And the command sees HCLOUD_TOKEN as Bitwarden's value, and linear-api-key in Terraform's maps with its revision
    And the command sees neither PUBSEC_VALUES, BWS_ACCESS_TOKEN nor PUBRULES_SECRETS_PROJECT
    And stderr mentions "From PUBSEC_VALUES: 2 secrets"
    And stdout is empty

  Scenario: A value ci_values names that PUBSEC_VALUES lacks stops the run
    Given PUBSEC_VALUES holds what ci-values sends
    And ci_values also names "gone-secret"
    When "pubsec run" runs a command that shows its environment, without bws
    Then it fails
    And stderr mentions "PUBSEC_VALUES lacks gone-secret"
    And the command did not run

  Scenario Outline: A PUBSEC_VALUES it cannot use stops the run, with none of it shown
    Given PUBSEC_VALUES is <given>
    When "pubsec run" runs a command that shows its environment, without bws
    Then it fails
    And stderr mentions "is not what pubsec ci-values sends"
    And stderr does not mention "leaky"
    And the command did not run

    Examples:
      | given               |
      | leaky               |
      | ["leaky"]           |
      | [{"key": "leaky"}]  |

  Scenario: PUBSEC_VALUES without ci_values stops the run
    Given PUBSEC_VALUES holds what ci-values sends
    And ci_values is null
    When "pubsec run" runs a command that shows its environment, without bws
    Then it fails
    And stderr mentions "has no ci_values"
    And the command did not run

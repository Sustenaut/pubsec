Feature: pubsec run runs one command with the repository's secrets in its environment
  What ./with-secrets runs: the Bitwarden project pubrules.json's bitwarden block names is
  read with bws and a read-only token, from BWS_ACCESS_TOKEN or the
  repository's .env, and each secret reaches the command, and only it, under
  its name, or Terraform's as TF_VAR_. Nothing is written to disk.

  Background:
    Given a scratch directory
    And the program under test is "pubsec"

  Scenario: Secrets reach the command under their names, and Terraform's as TF_VAR_
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    When the command runs through "pubsec run" with the token "tok"
    Then it succeeds
    And the command sees "TF_VAR_hcloud_token" as "h1"
    And the command sees "RESTIC_PASSWORD" as "r1"
    And the command sees "PUBRULES_SECRETS_PROJECT" as "infra"
    And the command does not see "HCLOUD_TOKEN"
    And the calling shell's environment is unchanged

  Scenario: In map mode the listed names go to Terraform as two maps
    Given a service whose Terraform takes its secrets as a map of "linear-api-key"
    And Bitwarden holds "linear-api-key" as "lin" and "slack-bot-token" as "xoxb" in the project "infra"
    When the command runs through "pubsec run" with the token "tok"
    Then it succeeds
    And the command sees "TF_VAR_secret_values" as "{"linear-api-key":"lin"}"
    And the command sees "LINEAR_API_KEY" as "lin"
    And the command sees "SLACK_BOT_TOKEN" as "xoxb"

  Scenario: Off a terminal, as in CI, it counts the secrets it read without naming them
    Given a service whose Terraform takes its secrets as a map of "linear-api-key"
    And Bitwarden holds "linear-api-key" as "lin" and "slack-bot-token" as "xoxb" in the project "infra"
    When the command runs through "pubsec run" with the token "tok"
    Then it succeeds
    And stderr mentions "From Bitwarden: 2 secrets"
    And stderr does not mention "SLACK_BOT_TOKEN"
    And stderr does not mention "slack-bot-token"

  Scenario: A token that cannot see the project stops before running anything
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "other"
    When the command runs through "pubsec run" with the token "tok"
    Then it fails
    And stderr mentions "can't see the project infra"
    And the command did not run

  Scenario: With no token and no terminal, it says where to put one
    Given a service whose Terraform declares "hcloud_token"
    When the command runs through "pubsec run" with no token
    Then it fails
    And stderr mentions "BWS_ACCESS_TOKEN=..."
    And stderr mentions "run this at a terminal, which asks for one"

  Scenario: The command's exit code is pubsec run's
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    When "pubsec run" runs a command that exits 7, with the token "tok"
    Then the exit code is 7

  Scenario: An aliases file also exports a secret under the name a tool reads
    Given a service whose Terraform declares "hcloud_token"
    And the aliases file "infra/aliases.json" maps "TAILSCALE_OAUTH_CLIENT_ID" to "ts-tf-client-id"
    And Bitwarden holds "ts-tf-client-id" as "c1" and "restic-password" as "r1" in the project "infra"
    When the command runs through "pubsec run" with the token "tok"
    Then it succeeds
    And the command sees "TAILSCALE_OAUTH_CLIENT_ID" as "c1"
    And the command sees "TS_TF_CLIENT_ID" as "c1"
    And the command sees "RESTIC_PASSWORD" as "r1"

  Scenario: An alias of a secret that is not in Bitwarden is reported and skipped
    Given a service whose Terraform declares "hcloud_token"
    And the aliases file "infra/aliases.json" maps "TAILSCALE_OAUTH_CLIENT_ID" to "missing"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    When the command runs through "pubsec run" with the token "tok"
    Then it succeeds
    And stderr mentions "no secret 'missing' in Bitwarden"
    And the command does not see "TAILSCALE_OAUTH_CLIENT_ID"

  Scenario: An alias must be usable as an environment variable name
    Given a service whose Terraform declares "hcloud_token"
    And the aliases file "infra/aliases.json" maps "tailscale-id" to "ts-tf-client-id"
    And Bitwarden holds "ts-tf-client-id" as "c1" and "restic-password" as "r1" in the project "infra"
    When the command runs through "pubsec run" with the token "tok"
    Then it fails
    And stderr mentions "not usable as an environment variable name"
    And the command did not run

  Scenario: The token can come from the repository's .env
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    And a file ".env" holding "export BWS_ACCESS_TOKEN='tok'"
    When the command runs through "pubsec run" with no token
    Then it succeeds
    And the command sees "TF_VAR_hcloud_token" as "h1"

  Scenario: pubsec run runs the command in --cwd
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    When the command runs through "pubsec run --cwd infra" with the token "tok"
    Then it succeeds
    And the command ran in "infra"

  Scenario: pubsec run needs a command after --
    Given a service whose Terraform declares "hcloud_token"
    When I run "pubsec run"
    Then the exit code is 2
    And stderr mentions "usage: pubsec run"

  Scenario: Without a bitwarden block it says what the block is for
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    And its pubrules.json has no bitwarden block
    When the command runs through "pubsec run" with the token "tok"
    Then it fails
    And stderr mentions "has no bitwarden block: it names the Bitwarden project to read"
    And the command did not run

  Scenario: A with-secrets.json is not read: the block is the only place
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    And its pubrules.json has no bitwarden block
    And a file "with-secrets.json" holding "{"project": "infra"}"
    When the command runs through "pubsec run" with the token "tok"
    Then it fails
    And stderr mentions "has no bitwarden block"
    And the command did not run

  Scenario Outline: A block of another version, not a block, or one missing its parts is refused
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    And its pubrules.json's bitwarden is <block>
    When the command runs through "pubsec run" with the token "tok"
    Then it fails
    And stderr mentions "<why>"
    And the command did not run

    Examples:
      | block                                | why                                       |
      | {"version": 2, "project": "infra"}   | which this pubsec reads; it has 2         |
      | {"project": "infra"}                 | which this pubsec reads; it has null      |
      | "infra"                              | bitwarden is not an object                |
      | {"version": 1}                                                         | names no project                     |
      | {"version": 1, "project": "infra", "terraform": "infra"}               | terraform is not an object           |
      | {"version": 1, "project": "infra", "terraform": {"secrets": "map"}}    | needs terraform.names_from           |
      | {"version": 1, "project": "infra", "aliases": "aliases.json"}          | aliases is a list of files           |
      | {"version": 1, "project": "infra", "aliases": ["gone.json"]}           | the aliases file gone.json does not exist |

  Scenario: A Terraform mode it doesn't know stops before running anything
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    And its pubrules.json's bitwarden is {"version": 1, "project": "infra", "terraform": {"secrets": "maps"}}
    When the command runs through "pubsec run" with the token "tok"
    Then it fails
    And stderr mentions "terraform.secrets is "declared" or "map", not "maps""
    And the command did not run

  Scenario: pubsec run says when the command is not there
    Given a service whose Terraform declares "hcloud_token"
    And Bitwarden holds "HCLOUD_TOKEN" as "h1" and "restic-password" as "r1" in the project "infra"
    When "pubsec run" runs the command "no-such-command", with the token "tok"
    Then the exit code is 127
    And stderr mentions "no-such-command: not found"

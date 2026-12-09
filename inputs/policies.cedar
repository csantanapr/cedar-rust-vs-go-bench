// P1: team-a actors may read the GitHub API over TLS.
@id("egress/team-a-github-read")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"api.github.com")
when { context.tls && context.port == 443 && context.method == "GET" };

// P2: only one repo may be labelled, and only by POST (L7 rule Substrate cannot express today).
@id("egress/team-a-label-issues")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"api.github.com")
when { context.tls && context.method == "POST" && context.path like "/repos/acme/triage/issues/*/labels" };

// P3: team-a actors may have the github token injected, but only on api.github.com.
@id("cred/team-a-github-token")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"ReleaseCredential",
        resource)
when { resource.provider == "k8s.io" && resource.namespace == "ns1" && resource.name == "github-token"
       && context.host == "api.github.com" };

// P4: untrusted-tier actors never receive a credential, whatever else permits it (forbid wins).
@id("cred/untrusted-never")
forbid (principal, action == Substrate::Action::"ReleaseCredential", resource)
when { principal.tier == "untrusted" };

// P5: fleet-wide guardrail: nothing leaves in cleartext.
@id("egress/no-cleartext")
forbid (principal, action == Substrate::Action::"HttpRequest", resource)
unless { context.tls };

// P6: team-a editors may resume/suspend actors in their atespace.
@id("api/team-a-editors")
permit (principal in Substrate::Atespace::"team-a",
        action in [Substrate::Action::"ResumeActor", Substrate::Action::"SuspendActor"],
        resource in Substrate::Atespace::"team-a");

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

@id("extra/0")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x0")
when { context.tls && context.method == "GET" };

@id("extra/1")
permit (principal in Substrate::Atespace::"team-x1",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x1")
when { context.tls && context.method == "GET" };

@id("extra/2")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x2")
when { context.tls && context.method == "GET" };

@id("extra/3")
permit (principal in Substrate::Atespace::"team-x3",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x3")
when { context.tls && context.method == "GET" };

@id("extra/4")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x4")
when { context.tls && context.method == "GET" };

@id("extra/5")
permit (principal in Substrate::Atespace::"team-x5",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x5")
when { context.tls && context.method == "GET" };

@id("extra/6")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x6")
when { context.tls && context.method == "GET" };

@id("extra/7")
permit (principal in Substrate::Atespace::"team-x7",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x7")
when { context.tls && context.method == "GET" };

@id("extra/8")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x8")
when { context.tls && context.method == "GET" };

@id("extra/9")
permit (principal in Substrate::Atespace::"team-x9",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x9")
when { context.tls && context.method == "GET" };

@id("extra/10")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x10")
when { context.tls && context.method == "GET" };

@id("extra/11")
permit (principal in Substrate::Atespace::"team-x11",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x11")
when { context.tls && context.method == "GET" };

@id("extra/12")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x12")
when { context.tls && context.method == "GET" };

@id("extra/13")
permit (principal in Substrate::Atespace::"team-x13",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x13")
when { context.tls && context.method == "GET" };

@id("extra/14")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x14")
when { context.tls && context.method == "GET" };

@id("extra/15")
permit (principal in Substrate::Atespace::"team-x15",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x15")
when { context.tls && context.method == "GET" };

@id("extra/16")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x16")
when { context.tls && context.method == "GET" };

@id("extra/17")
permit (principal in Substrate::Atespace::"team-x17",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x17")
when { context.tls && context.method == "GET" };

@id("extra/18")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x18")
when { context.tls && context.method == "GET" };

@id("extra/19")
permit (principal in Substrate::Atespace::"team-x19",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x19")
when { context.tls && context.method == "GET" };

@id("extra/20")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x20")
when { context.tls && context.method == "GET" };

@id("extra/21")
permit (principal in Substrate::Atespace::"team-x21",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x21")
when { context.tls && context.method == "GET" };

@id("extra/22")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x22")
when { context.tls && context.method == "GET" };

@id("extra/23")
permit (principal in Substrate::Atespace::"team-x23",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x23")
when { context.tls && context.method == "GET" };

@id("extra/24")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x24")
when { context.tls && context.method == "GET" };

@id("extra/25")
permit (principal in Substrate::Atespace::"team-x25",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x25")
when { context.tls && context.method == "GET" };

@id("extra/26")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x26")
when { context.tls && context.method == "GET" };

@id("extra/27")
permit (principal in Substrate::Atespace::"team-x27",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x27")
when { context.tls && context.method == "GET" };

@id("extra/28")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x28")
when { context.tls && context.method == "GET" };

@id("extra/29")
permit (principal in Substrate::Atespace::"team-x29",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x29")
when { context.tls && context.method == "GET" };

@id("extra/30")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x30")
when { context.tls && context.method == "GET" };

@id("extra/31")
permit (principal in Substrate::Atespace::"team-x31",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x31")
when { context.tls && context.method == "GET" };

@id("extra/32")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x32")
when { context.tls && context.method == "GET" };

@id("extra/33")
permit (principal in Substrate::Atespace::"team-x33",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x33")
when { context.tls && context.method == "GET" };

@id("extra/34")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x34")
when { context.tls && context.method == "GET" };

@id("extra/35")
permit (principal in Substrate::Atespace::"team-x35",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x35")
when { context.tls && context.method == "GET" };

@id("extra/36")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x36")
when { context.tls && context.method == "GET" };

@id("extra/37")
permit (principal in Substrate::Atespace::"team-x37",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x37")
when { context.tls && context.method == "GET" };

@id("extra/38")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x38")
when { context.tls && context.method == "GET" };

@id("extra/39")
permit (principal in Substrate::Atespace::"team-x39",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x39")
when { context.tls && context.method == "GET" };

@id("extra/40")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x40")
when { context.tls && context.method == "GET" };

@id("extra/41")
permit (principal in Substrate::Atespace::"team-x41",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x41")
when { context.tls && context.method == "GET" };

@id("extra/42")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x42")
when { context.tls && context.method == "GET" };

@id("extra/43")
permit (principal in Substrate::Atespace::"team-x43",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x43")
when { context.tls && context.method == "GET" };

@id("extra/44")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x44")
when { context.tls && context.method == "GET" };

@id("extra/45")
permit (principal in Substrate::Atespace::"team-x45",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x45")
when { context.tls && context.method == "GET" };

@id("extra/46")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x46")
when { context.tls && context.method == "GET" };

@id("extra/47")
permit (principal in Substrate::Atespace::"team-x47",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x47")
when { context.tls && context.method == "GET" };

@id("extra/48")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x48")
when { context.tls && context.method == "GET" };

@id("extra/49")
permit (principal in Substrate::Atespace::"team-x49",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x49")
when { context.tls && context.method == "GET" };

@id("extra/50")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x50")
when { context.tls && context.method == "GET" };

@id("extra/51")
permit (principal in Substrate::Atespace::"team-x51",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x51")
when { context.tls && context.method == "GET" };

@id("extra/52")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x52")
when { context.tls && context.method == "GET" };

@id("extra/53")
permit (principal in Substrate::Atespace::"team-x53",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x53")
when { context.tls && context.method == "GET" };

@id("extra/54")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x54")
when { context.tls && context.method == "GET" };

@id("extra/55")
permit (principal in Substrate::Atespace::"team-x55",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x55")
when { context.tls && context.method == "GET" };

@id("extra/56")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x56")
when { context.tls && context.method == "GET" };

@id("extra/57")
permit (principal in Substrate::Atespace::"team-x57",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x57")
when { context.tls && context.method == "GET" };

@id("extra/58")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x58")
when { context.tls && context.method == "GET" };

@id("extra/59")
permit (principal in Substrate::Atespace::"team-x59",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x59")
when { context.tls && context.method == "GET" };

@id("extra/60")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x60")
when { context.tls && context.method == "GET" };

@id("extra/61")
permit (principal in Substrate::Atespace::"team-x61",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x61")
when { context.tls && context.method == "GET" };

@id("extra/62")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x62")
when { context.tls && context.method == "GET" };

@id("extra/63")
permit (principal in Substrate::Atespace::"team-x63",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x63")
when { context.tls && context.method == "GET" };

@id("extra/64")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x64")
when { context.tls && context.method == "GET" };

@id("extra/65")
permit (principal in Substrate::Atespace::"team-x65",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x65")
when { context.tls && context.method == "GET" };

@id("extra/66")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x66")
when { context.tls && context.method == "GET" };

@id("extra/67")
permit (principal in Substrate::Atespace::"team-x67",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x67")
when { context.tls && context.method == "GET" };

@id("extra/68")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x68")
when { context.tls && context.method == "GET" };

@id("extra/69")
permit (principal in Substrate::Atespace::"team-x69",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x69")
when { context.tls && context.method == "GET" };

@id("extra/70")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x70")
when { context.tls && context.method == "GET" };

@id("extra/71")
permit (principal in Substrate::Atespace::"team-x71",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x71")
when { context.tls && context.method == "GET" };

@id("extra/72")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x72")
when { context.tls && context.method == "GET" };

@id("extra/73")
permit (principal in Substrate::Atespace::"team-x73",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x73")
when { context.tls && context.method == "GET" };

@id("extra/74")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x74")
when { context.tls && context.method == "GET" };

@id("extra/75")
permit (principal in Substrate::Atespace::"team-x75",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x75")
when { context.tls && context.method == "GET" };

@id("extra/76")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x76")
when { context.tls && context.method == "GET" };

@id("extra/77")
permit (principal in Substrate::Atespace::"team-x77",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x77")
when { context.tls && context.method == "GET" };

@id("extra/78")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x78")
when { context.tls && context.method == "GET" };

@id("extra/79")
permit (principal in Substrate::Atespace::"team-x79",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x79")
when { context.tls && context.method == "GET" };

@id("extra/80")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x80")
when { context.tls && context.method == "GET" };

@id("extra/81")
permit (principal in Substrate::Atespace::"team-x81",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x81")
when { context.tls && context.method == "GET" };

@id("extra/82")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x82")
when { context.tls && context.method == "GET" };

@id("extra/83")
permit (principal in Substrate::Atespace::"team-x83",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x83")
when { context.tls && context.method == "GET" };

@id("extra/84")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x84")
when { context.tls && context.method == "GET" };

@id("extra/85")
permit (principal in Substrate::Atespace::"team-x85",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x85")
when { context.tls && context.method == "GET" };

@id("extra/86")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x86")
when { context.tls && context.method == "GET" };

@id("extra/87")
permit (principal in Substrate::Atespace::"team-x87",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x87")
when { context.tls && context.method == "GET" };

@id("extra/88")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x88")
when { context.tls && context.method == "GET" };

@id("extra/89")
permit (principal in Substrate::Atespace::"team-x89",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x89")
when { context.tls && context.method == "GET" };

@id("extra/90")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x90")
when { context.tls && context.method == "GET" };

@id("extra/91")
permit (principal in Substrate::Atespace::"team-x91",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x91")
when { context.tls && context.method == "GET" };

@id("extra/92")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x92")
when { context.tls && context.method == "GET" };

@id("extra/93")
permit (principal in Substrate::Atespace::"team-x93",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x93")
when { context.tls && context.method == "GET" };

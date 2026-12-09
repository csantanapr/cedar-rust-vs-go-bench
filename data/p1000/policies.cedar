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

@id("extra/94")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x94")
when { context.tls && context.method == "GET" };

@id("extra/95")
permit (principal in Substrate::Atespace::"team-x95",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x95")
when { context.tls && context.method == "GET" };

@id("extra/96")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x96")
when { context.tls && context.method == "GET" };

@id("extra/97")
permit (principal in Substrate::Atespace::"team-x97",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x97")
when { context.tls && context.method == "GET" };

@id("extra/98")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x98")
when { context.tls && context.method == "GET" };

@id("extra/99")
permit (principal in Substrate::Atespace::"team-x99",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x99")
when { context.tls && context.method == "GET" };

@id("extra/100")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x100")
when { context.tls && context.method == "GET" };

@id("extra/101")
permit (principal in Substrate::Atespace::"team-x101",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x101")
when { context.tls && context.method == "GET" };

@id("extra/102")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x102")
when { context.tls && context.method == "GET" };

@id("extra/103")
permit (principal in Substrate::Atespace::"team-x103",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x103")
when { context.tls && context.method == "GET" };

@id("extra/104")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x104")
when { context.tls && context.method == "GET" };

@id("extra/105")
permit (principal in Substrate::Atespace::"team-x105",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x105")
when { context.tls && context.method == "GET" };

@id("extra/106")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x106")
when { context.tls && context.method == "GET" };

@id("extra/107")
permit (principal in Substrate::Atespace::"team-x107",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x107")
when { context.tls && context.method == "GET" };

@id("extra/108")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x108")
when { context.tls && context.method == "GET" };

@id("extra/109")
permit (principal in Substrate::Atespace::"team-x109",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x109")
when { context.tls && context.method == "GET" };

@id("extra/110")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x110")
when { context.tls && context.method == "GET" };

@id("extra/111")
permit (principal in Substrate::Atespace::"team-x111",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x111")
when { context.tls && context.method == "GET" };

@id("extra/112")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x112")
when { context.tls && context.method == "GET" };

@id("extra/113")
permit (principal in Substrate::Atespace::"team-x113",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x113")
when { context.tls && context.method == "GET" };

@id("extra/114")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x114")
when { context.tls && context.method == "GET" };

@id("extra/115")
permit (principal in Substrate::Atespace::"team-x115",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x115")
when { context.tls && context.method == "GET" };

@id("extra/116")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x116")
when { context.tls && context.method == "GET" };

@id("extra/117")
permit (principal in Substrate::Atespace::"team-x117",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x117")
when { context.tls && context.method == "GET" };

@id("extra/118")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x118")
when { context.tls && context.method == "GET" };

@id("extra/119")
permit (principal in Substrate::Atespace::"team-x119",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x119")
when { context.tls && context.method == "GET" };

@id("extra/120")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x120")
when { context.tls && context.method == "GET" };

@id("extra/121")
permit (principal in Substrate::Atespace::"team-x121",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x121")
when { context.tls && context.method == "GET" };

@id("extra/122")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x122")
when { context.tls && context.method == "GET" };

@id("extra/123")
permit (principal in Substrate::Atespace::"team-x123",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x123")
when { context.tls && context.method == "GET" };

@id("extra/124")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x124")
when { context.tls && context.method == "GET" };

@id("extra/125")
permit (principal in Substrate::Atespace::"team-x125",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x125")
when { context.tls && context.method == "GET" };

@id("extra/126")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x126")
when { context.tls && context.method == "GET" };

@id("extra/127")
permit (principal in Substrate::Atespace::"team-x127",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x127")
when { context.tls && context.method == "GET" };

@id("extra/128")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x128")
when { context.tls && context.method == "GET" };

@id("extra/129")
permit (principal in Substrate::Atespace::"team-x129",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x129")
when { context.tls && context.method == "GET" };

@id("extra/130")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x130")
when { context.tls && context.method == "GET" };

@id("extra/131")
permit (principal in Substrate::Atespace::"team-x131",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x131")
when { context.tls && context.method == "GET" };

@id("extra/132")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x132")
when { context.tls && context.method == "GET" };

@id("extra/133")
permit (principal in Substrate::Atespace::"team-x133",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x133")
when { context.tls && context.method == "GET" };

@id("extra/134")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x134")
when { context.tls && context.method == "GET" };

@id("extra/135")
permit (principal in Substrate::Atespace::"team-x135",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x135")
when { context.tls && context.method == "GET" };

@id("extra/136")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x136")
when { context.tls && context.method == "GET" };

@id("extra/137")
permit (principal in Substrate::Atespace::"team-x137",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x137")
when { context.tls && context.method == "GET" };

@id("extra/138")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x138")
when { context.tls && context.method == "GET" };

@id("extra/139")
permit (principal in Substrate::Atespace::"team-x139",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x139")
when { context.tls && context.method == "GET" };

@id("extra/140")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x140")
when { context.tls && context.method == "GET" };

@id("extra/141")
permit (principal in Substrate::Atespace::"team-x141",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x141")
when { context.tls && context.method == "GET" };

@id("extra/142")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x142")
when { context.tls && context.method == "GET" };

@id("extra/143")
permit (principal in Substrate::Atespace::"team-x143",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x143")
when { context.tls && context.method == "GET" };

@id("extra/144")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x144")
when { context.tls && context.method == "GET" };

@id("extra/145")
permit (principal in Substrate::Atespace::"team-x145",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x145")
when { context.tls && context.method == "GET" };

@id("extra/146")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x146")
when { context.tls && context.method == "GET" };

@id("extra/147")
permit (principal in Substrate::Atespace::"team-x147",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x147")
when { context.tls && context.method == "GET" };

@id("extra/148")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x148")
when { context.tls && context.method == "GET" };

@id("extra/149")
permit (principal in Substrate::Atespace::"team-x149",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x149")
when { context.tls && context.method == "GET" };

@id("extra/150")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x150")
when { context.tls && context.method == "GET" };

@id("extra/151")
permit (principal in Substrate::Atespace::"team-x151",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x151")
when { context.tls && context.method == "GET" };

@id("extra/152")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x152")
when { context.tls && context.method == "GET" };

@id("extra/153")
permit (principal in Substrate::Atespace::"team-x153",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x153")
when { context.tls && context.method == "GET" };

@id("extra/154")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x154")
when { context.tls && context.method == "GET" };

@id("extra/155")
permit (principal in Substrate::Atespace::"team-x155",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x155")
when { context.tls && context.method == "GET" };

@id("extra/156")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x156")
when { context.tls && context.method == "GET" };

@id("extra/157")
permit (principal in Substrate::Atespace::"team-x157",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x157")
when { context.tls && context.method == "GET" };

@id("extra/158")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x158")
when { context.tls && context.method == "GET" };

@id("extra/159")
permit (principal in Substrate::Atespace::"team-x159",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x159")
when { context.tls && context.method == "GET" };

@id("extra/160")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x160")
when { context.tls && context.method == "GET" };

@id("extra/161")
permit (principal in Substrate::Atespace::"team-x161",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x161")
when { context.tls && context.method == "GET" };

@id("extra/162")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x162")
when { context.tls && context.method == "GET" };

@id("extra/163")
permit (principal in Substrate::Atespace::"team-x163",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x163")
when { context.tls && context.method == "GET" };

@id("extra/164")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x164")
when { context.tls && context.method == "GET" };

@id("extra/165")
permit (principal in Substrate::Atespace::"team-x165",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x165")
when { context.tls && context.method == "GET" };

@id("extra/166")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x166")
when { context.tls && context.method == "GET" };

@id("extra/167")
permit (principal in Substrate::Atespace::"team-x167",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x167")
when { context.tls && context.method == "GET" };

@id("extra/168")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x168")
when { context.tls && context.method == "GET" };

@id("extra/169")
permit (principal in Substrate::Atespace::"team-x169",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x169")
when { context.tls && context.method == "GET" };

@id("extra/170")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x170")
when { context.tls && context.method == "GET" };

@id("extra/171")
permit (principal in Substrate::Atespace::"team-x171",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x171")
when { context.tls && context.method == "GET" };

@id("extra/172")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x172")
when { context.tls && context.method == "GET" };

@id("extra/173")
permit (principal in Substrate::Atespace::"team-x173",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x173")
when { context.tls && context.method == "GET" };

@id("extra/174")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x174")
when { context.tls && context.method == "GET" };

@id("extra/175")
permit (principal in Substrate::Atespace::"team-x175",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x175")
when { context.tls && context.method == "GET" };

@id("extra/176")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x176")
when { context.tls && context.method == "GET" };

@id("extra/177")
permit (principal in Substrate::Atespace::"team-x177",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x177")
when { context.tls && context.method == "GET" };

@id("extra/178")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x178")
when { context.tls && context.method == "GET" };

@id("extra/179")
permit (principal in Substrate::Atespace::"team-x179",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x179")
when { context.tls && context.method == "GET" };

@id("extra/180")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x180")
when { context.tls && context.method == "GET" };

@id("extra/181")
permit (principal in Substrate::Atespace::"team-x181",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x181")
when { context.tls && context.method == "GET" };

@id("extra/182")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x182")
when { context.tls && context.method == "GET" };

@id("extra/183")
permit (principal in Substrate::Atespace::"team-x183",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x183")
when { context.tls && context.method == "GET" };

@id("extra/184")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x184")
when { context.tls && context.method == "GET" };

@id("extra/185")
permit (principal in Substrate::Atespace::"team-x185",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x185")
when { context.tls && context.method == "GET" };

@id("extra/186")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x186")
when { context.tls && context.method == "GET" };

@id("extra/187")
permit (principal in Substrate::Atespace::"team-x187",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x187")
when { context.tls && context.method == "GET" };

@id("extra/188")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x188")
when { context.tls && context.method == "GET" };

@id("extra/189")
permit (principal in Substrate::Atespace::"team-x189",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x189")
when { context.tls && context.method == "GET" };

@id("extra/190")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x190")
when { context.tls && context.method == "GET" };

@id("extra/191")
permit (principal in Substrate::Atespace::"team-x191",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x191")
when { context.tls && context.method == "GET" };

@id("extra/192")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x192")
when { context.tls && context.method == "GET" };

@id("extra/193")
permit (principal in Substrate::Atespace::"team-x193",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x193")
when { context.tls && context.method == "GET" };

@id("extra/194")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x194")
when { context.tls && context.method == "GET" };

@id("extra/195")
permit (principal in Substrate::Atespace::"team-x195",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x195")
when { context.tls && context.method == "GET" };

@id("extra/196")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x196")
when { context.tls && context.method == "GET" };

@id("extra/197")
permit (principal in Substrate::Atespace::"team-x197",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x197")
when { context.tls && context.method == "GET" };

@id("extra/198")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x198")
when { context.tls && context.method == "GET" };

@id("extra/199")
permit (principal in Substrate::Atespace::"team-x199",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x199")
when { context.tls && context.method == "GET" };

@id("extra/200")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x200")
when { context.tls && context.method == "GET" };

@id("extra/201")
permit (principal in Substrate::Atespace::"team-x201",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x201")
when { context.tls && context.method == "GET" };

@id("extra/202")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x202")
when { context.tls && context.method == "GET" };

@id("extra/203")
permit (principal in Substrate::Atespace::"team-x203",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x203")
when { context.tls && context.method == "GET" };

@id("extra/204")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x204")
when { context.tls && context.method == "GET" };

@id("extra/205")
permit (principal in Substrate::Atespace::"team-x205",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x205")
when { context.tls && context.method == "GET" };

@id("extra/206")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x206")
when { context.tls && context.method == "GET" };

@id("extra/207")
permit (principal in Substrate::Atespace::"team-x207",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x207")
when { context.tls && context.method == "GET" };

@id("extra/208")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x208")
when { context.tls && context.method == "GET" };

@id("extra/209")
permit (principal in Substrate::Atespace::"team-x209",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x209")
when { context.tls && context.method == "GET" };

@id("extra/210")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x210")
when { context.tls && context.method == "GET" };

@id("extra/211")
permit (principal in Substrate::Atespace::"team-x211",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x211")
when { context.tls && context.method == "GET" };

@id("extra/212")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x212")
when { context.tls && context.method == "GET" };

@id("extra/213")
permit (principal in Substrate::Atespace::"team-x213",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x213")
when { context.tls && context.method == "GET" };

@id("extra/214")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x214")
when { context.tls && context.method == "GET" };

@id("extra/215")
permit (principal in Substrate::Atespace::"team-x215",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x215")
when { context.tls && context.method == "GET" };

@id("extra/216")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x216")
when { context.tls && context.method == "GET" };

@id("extra/217")
permit (principal in Substrate::Atespace::"team-x217",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x217")
when { context.tls && context.method == "GET" };

@id("extra/218")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x218")
when { context.tls && context.method == "GET" };

@id("extra/219")
permit (principal in Substrate::Atespace::"team-x219",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x219")
when { context.tls && context.method == "GET" };

@id("extra/220")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x220")
when { context.tls && context.method == "GET" };

@id("extra/221")
permit (principal in Substrate::Atespace::"team-x221",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x221")
when { context.tls && context.method == "GET" };

@id("extra/222")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x222")
when { context.tls && context.method == "GET" };

@id("extra/223")
permit (principal in Substrate::Atespace::"team-x223",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x223")
when { context.tls && context.method == "GET" };

@id("extra/224")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x224")
when { context.tls && context.method == "GET" };

@id("extra/225")
permit (principal in Substrate::Atespace::"team-x225",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x225")
when { context.tls && context.method == "GET" };

@id("extra/226")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x226")
when { context.tls && context.method == "GET" };

@id("extra/227")
permit (principal in Substrate::Atespace::"team-x227",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x227")
when { context.tls && context.method == "GET" };

@id("extra/228")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x228")
when { context.tls && context.method == "GET" };

@id("extra/229")
permit (principal in Substrate::Atespace::"team-x229",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x229")
when { context.tls && context.method == "GET" };

@id("extra/230")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x230")
when { context.tls && context.method == "GET" };

@id("extra/231")
permit (principal in Substrate::Atespace::"team-x231",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x231")
when { context.tls && context.method == "GET" };

@id("extra/232")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x232")
when { context.tls && context.method == "GET" };

@id("extra/233")
permit (principal in Substrate::Atespace::"team-x233",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x233")
when { context.tls && context.method == "GET" };

@id("extra/234")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x234")
when { context.tls && context.method == "GET" };

@id("extra/235")
permit (principal in Substrate::Atespace::"team-x235",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x235")
when { context.tls && context.method == "GET" };

@id("extra/236")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x236")
when { context.tls && context.method == "GET" };

@id("extra/237")
permit (principal in Substrate::Atespace::"team-x237",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x237")
when { context.tls && context.method == "GET" };

@id("extra/238")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x238")
when { context.tls && context.method == "GET" };

@id("extra/239")
permit (principal in Substrate::Atespace::"team-x239",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x239")
when { context.tls && context.method == "GET" };

@id("extra/240")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x240")
when { context.tls && context.method == "GET" };

@id("extra/241")
permit (principal in Substrate::Atespace::"team-x241",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x241")
when { context.tls && context.method == "GET" };

@id("extra/242")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x242")
when { context.tls && context.method == "GET" };

@id("extra/243")
permit (principal in Substrate::Atespace::"team-x243",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x243")
when { context.tls && context.method == "GET" };

@id("extra/244")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x244")
when { context.tls && context.method == "GET" };

@id("extra/245")
permit (principal in Substrate::Atespace::"team-x245",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x245")
when { context.tls && context.method == "GET" };

@id("extra/246")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x246")
when { context.tls && context.method == "GET" };

@id("extra/247")
permit (principal in Substrate::Atespace::"team-x247",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x247")
when { context.tls && context.method == "GET" };

@id("extra/248")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x248")
when { context.tls && context.method == "GET" };

@id("extra/249")
permit (principal in Substrate::Atespace::"team-x249",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x249")
when { context.tls && context.method == "GET" };

@id("extra/250")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x250")
when { context.tls && context.method == "GET" };

@id("extra/251")
permit (principal in Substrate::Atespace::"team-x251",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x251")
when { context.tls && context.method == "GET" };

@id("extra/252")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x252")
when { context.tls && context.method == "GET" };

@id("extra/253")
permit (principal in Substrate::Atespace::"team-x253",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x253")
when { context.tls && context.method == "GET" };

@id("extra/254")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x254")
when { context.tls && context.method == "GET" };

@id("extra/255")
permit (principal in Substrate::Atespace::"team-x255",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x255")
when { context.tls && context.method == "GET" };

@id("extra/256")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x256")
when { context.tls && context.method == "GET" };

@id("extra/257")
permit (principal in Substrate::Atespace::"team-x257",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x257")
when { context.tls && context.method == "GET" };

@id("extra/258")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x258")
when { context.tls && context.method == "GET" };

@id("extra/259")
permit (principal in Substrate::Atespace::"team-x259",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x259")
when { context.tls && context.method == "GET" };

@id("extra/260")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x260")
when { context.tls && context.method == "GET" };

@id("extra/261")
permit (principal in Substrate::Atespace::"team-x261",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x261")
when { context.tls && context.method == "GET" };

@id("extra/262")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x262")
when { context.tls && context.method == "GET" };

@id("extra/263")
permit (principal in Substrate::Atespace::"team-x263",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x263")
when { context.tls && context.method == "GET" };

@id("extra/264")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x264")
when { context.tls && context.method == "GET" };

@id("extra/265")
permit (principal in Substrate::Atespace::"team-x265",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x265")
when { context.tls && context.method == "GET" };

@id("extra/266")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x266")
when { context.tls && context.method == "GET" };

@id("extra/267")
permit (principal in Substrate::Atespace::"team-x267",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x267")
when { context.tls && context.method == "GET" };

@id("extra/268")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x268")
when { context.tls && context.method == "GET" };

@id("extra/269")
permit (principal in Substrate::Atespace::"team-x269",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x269")
when { context.tls && context.method == "GET" };

@id("extra/270")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x270")
when { context.tls && context.method == "GET" };

@id("extra/271")
permit (principal in Substrate::Atespace::"team-x271",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x271")
when { context.tls && context.method == "GET" };

@id("extra/272")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x272")
when { context.tls && context.method == "GET" };

@id("extra/273")
permit (principal in Substrate::Atespace::"team-x273",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x273")
when { context.tls && context.method == "GET" };

@id("extra/274")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x274")
when { context.tls && context.method == "GET" };

@id("extra/275")
permit (principal in Substrate::Atespace::"team-x275",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x275")
when { context.tls && context.method == "GET" };

@id("extra/276")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x276")
when { context.tls && context.method == "GET" };

@id("extra/277")
permit (principal in Substrate::Atespace::"team-x277",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x277")
when { context.tls && context.method == "GET" };

@id("extra/278")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x278")
when { context.tls && context.method == "GET" };

@id("extra/279")
permit (principal in Substrate::Atespace::"team-x279",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x279")
when { context.tls && context.method == "GET" };

@id("extra/280")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x280")
when { context.tls && context.method == "GET" };

@id("extra/281")
permit (principal in Substrate::Atespace::"team-x281",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x281")
when { context.tls && context.method == "GET" };

@id("extra/282")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x282")
when { context.tls && context.method == "GET" };

@id("extra/283")
permit (principal in Substrate::Atespace::"team-x283",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x283")
when { context.tls && context.method == "GET" };

@id("extra/284")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x284")
when { context.tls && context.method == "GET" };

@id("extra/285")
permit (principal in Substrate::Atespace::"team-x285",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x285")
when { context.tls && context.method == "GET" };

@id("extra/286")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x286")
when { context.tls && context.method == "GET" };

@id("extra/287")
permit (principal in Substrate::Atespace::"team-x287",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x287")
when { context.tls && context.method == "GET" };

@id("extra/288")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x288")
when { context.tls && context.method == "GET" };

@id("extra/289")
permit (principal in Substrate::Atespace::"team-x289",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x289")
when { context.tls && context.method == "GET" };

@id("extra/290")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x290")
when { context.tls && context.method == "GET" };

@id("extra/291")
permit (principal in Substrate::Atespace::"team-x291",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x291")
when { context.tls && context.method == "GET" };

@id("extra/292")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x292")
when { context.tls && context.method == "GET" };

@id("extra/293")
permit (principal in Substrate::Atespace::"team-x293",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x293")
when { context.tls && context.method == "GET" };

@id("extra/294")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x294")
when { context.tls && context.method == "GET" };

@id("extra/295")
permit (principal in Substrate::Atespace::"team-x295",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x295")
when { context.tls && context.method == "GET" };

@id("extra/296")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x296")
when { context.tls && context.method == "GET" };

@id("extra/297")
permit (principal in Substrate::Atespace::"team-x297",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x297")
when { context.tls && context.method == "GET" };

@id("extra/298")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x298")
when { context.tls && context.method == "GET" };

@id("extra/299")
permit (principal in Substrate::Atespace::"team-x299",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x299")
when { context.tls && context.method == "GET" };

@id("extra/300")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x300")
when { context.tls && context.method == "GET" };

@id("extra/301")
permit (principal in Substrate::Atespace::"team-x301",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x301")
when { context.tls && context.method == "GET" };

@id("extra/302")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x302")
when { context.tls && context.method == "GET" };

@id("extra/303")
permit (principal in Substrate::Atespace::"team-x303",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x303")
when { context.tls && context.method == "GET" };

@id("extra/304")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x304")
when { context.tls && context.method == "GET" };

@id("extra/305")
permit (principal in Substrate::Atespace::"team-x305",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x305")
when { context.tls && context.method == "GET" };

@id("extra/306")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x306")
when { context.tls && context.method == "GET" };

@id("extra/307")
permit (principal in Substrate::Atespace::"team-x307",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x307")
when { context.tls && context.method == "GET" };

@id("extra/308")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x308")
when { context.tls && context.method == "GET" };

@id("extra/309")
permit (principal in Substrate::Atespace::"team-x309",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x309")
when { context.tls && context.method == "GET" };

@id("extra/310")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x310")
when { context.tls && context.method == "GET" };

@id("extra/311")
permit (principal in Substrate::Atespace::"team-x311",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x311")
when { context.tls && context.method == "GET" };

@id("extra/312")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x312")
when { context.tls && context.method == "GET" };

@id("extra/313")
permit (principal in Substrate::Atespace::"team-x313",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x313")
when { context.tls && context.method == "GET" };

@id("extra/314")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x314")
when { context.tls && context.method == "GET" };

@id("extra/315")
permit (principal in Substrate::Atespace::"team-x315",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x315")
when { context.tls && context.method == "GET" };

@id("extra/316")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x316")
when { context.tls && context.method == "GET" };

@id("extra/317")
permit (principal in Substrate::Atespace::"team-x317",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x317")
when { context.tls && context.method == "GET" };

@id("extra/318")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x318")
when { context.tls && context.method == "GET" };

@id("extra/319")
permit (principal in Substrate::Atespace::"team-x319",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x319")
when { context.tls && context.method == "GET" };

@id("extra/320")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x320")
when { context.tls && context.method == "GET" };

@id("extra/321")
permit (principal in Substrate::Atespace::"team-x321",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x321")
when { context.tls && context.method == "GET" };

@id("extra/322")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x322")
when { context.tls && context.method == "GET" };

@id("extra/323")
permit (principal in Substrate::Atespace::"team-x323",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x323")
when { context.tls && context.method == "GET" };

@id("extra/324")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x324")
when { context.tls && context.method == "GET" };

@id("extra/325")
permit (principal in Substrate::Atespace::"team-x325",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x325")
when { context.tls && context.method == "GET" };

@id("extra/326")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x326")
when { context.tls && context.method == "GET" };

@id("extra/327")
permit (principal in Substrate::Atespace::"team-x327",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x327")
when { context.tls && context.method == "GET" };

@id("extra/328")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x328")
when { context.tls && context.method == "GET" };

@id("extra/329")
permit (principal in Substrate::Atespace::"team-x329",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x329")
when { context.tls && context.method == "GET" };

@id("extra/330")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x330")
when { context.tls && context.method == "GET" };

@id("extra/331")
permit (principal in Substrate::Atespace::"team-x331",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x331")
when { context.tls && context.method == "GET" };

@id("extra/332")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x332")
when { context.tls && context.method == "GET" };

@id("extra/333")
permit (principal in Substrate::Atespace::"team-x333",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x333")
when { context.tls && context.method == "GET" };

@id("extra/334")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x334")
when { context.tls && context.method == "GET" };

@id("extra/335")
permit (principal in Substrate::Atespace::"team-x335",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x335")
when { context.tls && context.method == "GET" };

@id("extra/336")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x336")
when { context.tls && context.method == "GET" };

@id("extra/337")
permit (principal in Substrate::Atespace::"team-x337",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x337")
when { context.tls && context.method == "GET" };

@id("extra/338")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x338")
when { context.tls && context.method == "GET" };

@id("extra/339")
permit (principal in Substrate::Atespace::"team-x339",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x339")
when { context.tls && context.method == "GET" };

@id("extra/340")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x340")
when { context.tls && context.method == "GET" };

@id("extra/341")
permit (principal in Substrate::Atespace::"team-x341",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x341")
when { context.tls && context.method == "GET" };

@id("extra/342")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x342")
when { context.tls && context.method == "GET" };

@id("extra/343")
permit (principal in Substrate::Atespace::"team-x343",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x343")
when { context.tls && context.method == "GET" };

@id("extra/344")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x344")
when { context.tls && context.method == "GET" };

@id("extra/345")
permit (principal in Substrate::Atespace::"team-x345",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x345")
when { context.tls && context.method == "GET" };

@id("extra/346")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x346")
when { context.tls && context.method == "GET" };

@id("extra/347")
permit (principal in Substrate::Atespace::"team-x347",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x347")
when { context.tls && context.method == "GET" };

@id("extra/348")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x348")
when { context.tls && context.method == "GET" };

@id("extra/349")
permit (principal in Substrate::Atespace::"team-x349",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x349")
when { context.tls && context.method == "GET" };

@id("extra/350")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x350")
when { context.tls && context.method == "GET" };

@id("extra/351")
permit (principal in Substrate::Atespace::"team-x351",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x351")
when { context.tls && context.method == "GET" };

@id("extra/352")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x352")
when { context.tls && context.method == "GET" };

@id("extra/353")
permit (principal in Substrate::Atespace::"team-x353",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x353")
when { context.tls && context.method == "GET" };

@id("extra/354")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x354")
when { context.tls && context.method == "GET" };

@id("extra/355")
permit (principal in Substrate::Atespace::"team-x355",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x355")
when { context.tls && context.method == "GET" };

@id("extra/356")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x356")
when { context.tls && context.method == "GET" };

@id("extra/357")
permit (principal in Substrate::Atespace::"team-x357",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x357")
when { context.tls && context.method == "GET" };

@id("extra/358")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x358")
when { context.tls && context.method == "GET" };

@id("extra/359")
permit (principal in Substrate::Atespace::"team-x359",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x359")
when { context.tls && context.method == "GET" };

@id("extra/360")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x360")
when { context.tls && context.method == "GET" };

@id("extra/361")
permit (principal in Substrate::Atespace::"team-x361",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x361")
when { context.tls && context.method == "GET" };

@id("extra/362")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x362")
when { context.tls && context.method == "GET" };

@id("extra/363")
permit (principal in Substrate::Atespace::"team-x363",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x363")
when { context.tls && context.method == "GET" };

@id("extra/364")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x364")
when { context.tls && context.method == "GET" };

@id("extra/365")
permit (principal in Substrate::Atespace::"team-x365",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x365")
when { context.tls && context.method == "GET" };

@id("extra/366")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x366")
when { context.tls && context.method == "GET" };

@id("extra/367")
permit (principal in Substrate::Atespace::"team-x367",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x367")
when { context.tls && context.method == "GET" };

@id("extra/368")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x368")
when { context.tls && context.method == "GET" };

@id("extra/369")
permit (principal in Substrate::Atespace::"team-x369",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x369")
when { context.tls && context.method == "GET" };

@id("extra/370")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x370")
when { context.tls && context.method == "GET" };

@id("extra/371")
permit (principal in Substrate::Atespace::"team-x371",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x371")
when { context.tls && context.method == "GET" };

@id("extra/372")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x372")
when { context.tls && context.method == "GET" };

@id("extra/373")
permit (principal in Substrate::Atespace::"team-x373",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x373")
when { context.tls && context.method == "GET" };

@id("extra/374")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x374")
when { context.tls && context.method == "GET" };

@id("extra/375")
permit (principal in Substrate::Atespace::"team-x375",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x375")
when { context.tls && context.method == "GET" };

@id("extra/376")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x376")
when { context.tls && context.method == "GET" };

@id("extra/377")
permit (principal in Substrate::Atespace::"team-x377",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x377")
when { context.tls && context.method == "GET" };

@id("extra/378")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x378")
when { context.tls && context.method == "GET" };

@id("extra/379")
permit (principal in Substrate::Atespace::"team-x379",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x379")
when { context.tls && context.method == "GET" };

@id("extra/380")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x380")
when { context.tls && context.method == "GET" };

@id("extra/381")
permit (principal in Substrate::Atespace::"team-x381",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x381")
when { context.tls && context.method == "GET" };

@id("extra/382")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x382")
when { context.tls && context.method == "GET" };

@id("extra/383")
permit (principal in Substrate::Atespace::"team-x383",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x383")
when { context.tls && context.method == "GET" };

@id("extra/384")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x384")
when { context.tls && context.method == "GET" };

@id("extra/385")
permit (principal in Substrate::Atespace::"team-x385",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x385")
when { context.tls && context.method == "GET" };

@id("extra/386")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x386")
when { context.tls && context.method == "GET" };

@id("extra/387")
permit (principal in Substrate::Atespace::"team-x387",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x387")
when { context.tls && context.method == "GET" };

@id("extra/388")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x388")
when { context.tls && context.method == "GET" };

@id("extra/389")
permit (principal in Substrate::Atespace::"team-x389",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x389")
when { context.tls && context.method == "GET" };

@id("extra/390")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x390")
when { context.tls && context.method == "GET" };

@id("extra/391")
permit (principal in Substrate::Atespace::"team-x391",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x391")
when { context.tls && context.method == "GET" };

@id("extra/392")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x392")
when { context.tls && context.method == "GET" };

@id("extra/393")
permit (principal in Substrate::Atespace::"team-x393",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x393")
when { context.tls && context.method == "GET" };

@id("extra/394")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x394")
when { context.tls && context.method == "GET" };

@id("extra/395")
permit (principal in Substrate::Atespace::"team-x395",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x395")
when { context.tls && context.method == "GET" };

@id("extra/396")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x396")
when { context.tls && context.method == "GET" };

@id("extra/397")
permit (principal in Substrate::Atespace::"team-x397",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x397")
when { context.tls && context.method == "GET" };

@id("extra/398")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x398")
when { context.tls && context.method == "GET" };

@id("extra/399")
permit (principal in Substrate::Atespace::"team-x399",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x399")
when { context.tls && context.method == "GET" };

@id("extra/400")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x400")
when { context.tls && context.method == "GET" };

@id("extra/401")
permit (principal in Substrate::Atespace::"team-x401",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x401")
when { context.tls && context.method == "GET" };

@id("extra/402")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x402")
when { context.tls && context.method == "GET" };

@id("extra/403")
permit (principal in Substrate::Atespace::"team-x403",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x403")
when { context.tls && context.method == "GET" };

@id("extra/404")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x404")
when { context.tls && context.method == "GET" };

@id("extra/405")
permit (principal in Substrate::Atespace::"team-x405",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x405")
when { context.tls && context.method == "GET" };

@id("extra/406")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x406")
when { context.tls && context.method == "GET" };

@id("extra/407")
permit (principal in Substrate::Atespace::"team-x407",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x407")
when { context.tls && context.method == "GET" };

@id("extra/408")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x408")
when { context.tls && context.method == "GET" };

@id("extra/409")
permit (principal in Substrate::Atespace::"team-x409",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x409")
when { context.tls && context.method == "GET" };

@id("extra/410")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x410")
when { context.tls && context.method == "GET" };

@id("extra/411")
permit (principal in Substrate::Atespace::"team-x411",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x411")
when { context.tls && context.method == "GET" };

@id("extra/412")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x412")
when { context.tls && context.method == "GET" };

@id("extra/413")
permit (principal in Substrate::Atespace::"team-x413",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x413")
when { context.tls && context.method == "GET" };

@id("extra/414")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x414")
when { context.tls && context.method == "GET" };

@id("extra/415")
permit (principal in Substrate::Atespace::"team-x415",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x415")
when { context.tls && context.method == "GET" };

@id("extra/416")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x416")
when { context.tls && context.method == "GET" };

@id("extra/417")
permit (principal in Substrate::Atespace::"team-x417",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x417")
when { context.tls && context.method == "GET" };

@id("extra/418")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x418")
when { context.tls && context.method == "GET" };

@id("extra/419")
permit (principal in Substrate::Atespace::"team-x419",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x419")
when { context.tls && context.method == "GET" };

@id("extra/420")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x420")
when { context.tls && context.method == "GET" };

@id("extra/421")
permit (principal in Substrate::Atespace::"team-x421",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x421")
when { context.tls && context.method == "GET" };

@id("extra/422")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x422")
when { context.tls && context.method == "GET" };

@id("extra/423")
permit (principal in Substrate::Atespace::"team-x423",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x423")
when { context.tls && context.method == "GET" };

@id("extra/424")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x424")
when { context.tls && context.method == "GET" };

@id("extra/425")
permit (principal in Substrate::Atespace::"team-x425",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x425")
when { context.tls && context.method == "GET" };

@id("extra/426")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x426")
when { context.tls && context.method == "GET" };

@id("extra/427")
permit (principal in Substrate::Atespace::"team-x427",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x427")
when { context.tls && context.method == "GET" };

@id("extra/428")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x428")
when { context.tls && context.method == "GET" };

@id("extra/429")
permit (principal in Substrate::Atespace::"team-x429",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x429")
when { context.tls && context.method == "GET" };

@id("extra/430")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x430")
when { context.tls && context.method == "GET" };

@id("extra/431")
permit (principal in Substrate::Atespace::"team-x431",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x431")
when { context.tls && context.method == "GET" };

@id("extra/432")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x432")
when { context.tls && context.method == "GET" };

@id("extra/433")
permit (principal in Substrate::Atespace::"team-x433",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x433")
when { context.tls && context.method == "GET" };

@id("extra/434")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x434")
when { context.tls && context.method == "GET" };

@id("extra/435")
permit (principal in Substrate::Atespace::"team-x435",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x435")
when { context.tls && context.method == "GET" };

@id("extra/436")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x436")
when { context.tls && context.method == "GET" };

@id("extra/437")
permit (principal in Substrate::Atespace::"team-x437",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x437")
when { context.tls && context.method == "GET" };

@id("extra/438")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x438")
when { context.tls && context.method == "GET" };

@id("extra/439")
permit (principal in Substrate::Atespace::"team-x439",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x439")
when { context.tls && context.method == "GET" };

@id("extra/440")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x440")
when { context.tls && context.method == "GET" };

@id("extra/441")
permit (principal in Substrate::Atespace::"team-x441",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x441")
when { context.tls && context.method == "GET" };

@id("extra/442")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x442")
when { context.tls && context.method == "GET" };

@id("extra/443")
permit (principal in Substrate::Atespace::"team-x443",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x443")
when { context.tls && context.method == "GET" };

@id("extra/444")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x444")
when { context.tls && context.method == "GET" };

@id("extra/445")
permit (principal in Substrate::Atespace::"team-x445",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x445")
when { context.tls && context.method == "GET" };

@id("extra/446")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x446")
when { context.tls && context.method == "GET" };

@id("extra/447")
permit (principal in Substrate::Atespace::"team-x447",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x447")
when { context.tls && context.method == "GET" };

@id("extra/448")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x448")
when { context.tls && context.method == "GET" };

@id("extra/449")
permit (principal in Substrate::Atespace::"team-x449",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x449")
when { context.tls && context.method == "GET" };

@id("extra/450")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x450")
when { context.tls && context.method == "GET" };

@id("extra/451")
permit (principal in Substrate::Atespace::"team-x451",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x451")
when { context.tls && context.method == "GET" };

@id("extra/452")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x452")
when { context.tls && context.method == "GET" };

@id("extra/453")
permit (principal in Substrate::Atespace::"team-x453",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x453")
when { context.tls && context.method == "GET" };

@id("extra/454")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x454")
when { context.tls && context.method == "GET" };

@id("extra/455")
permit (principal in Substrate::Atespace::"team-x455",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x455")
when { context.tls && context.method == "GET" };

@id("extra/456")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x456")
when { context.tls && context.method == "GET" };

@id("extra/457")
permit (principal in Substrate::Atespace::"team-x457",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x457")
when { context.tls && context.method == "GET" };

@id("extra/458")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x458")
when { context.tls && context.method == "GET" };

@id("extra/459")
permit (principal in Substrate::Atespace::"team-x459",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x459")
when { context.tls && context.method == "GET" };

@id("extra/460")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x460")
when { context.tls && context.method == "GET" };

@id("extra/461")
permit (principal in Substrate::Atespace::"team-x461",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x461")
when { context.tls && context.method == "GET" };

@id("extra/462")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x462")
when { context.tls && context.method == "GET" };

@id("extra/463")
permit (principal in Substrate::Atespace::"team-x463",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x463")
when { context.tls && context.method == "GET" };

@id("extra/464")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x464")
when { context.tls && context.method == "GET" };

@id("extra/465")
permit (principal in Substrate::Atespace::"team-x465",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x465")
when { context.tls && context.method == "GET" };

@id("extra/466")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x466")
when { context.tls && context.method == "GET" };

@id("extra/467")
permit (principal in Substrate::Atespace::"team-x467",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x467")
when { context.tls && context.method == "GET" };

@id("extra/468")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x468")
when { context.tls && context.method == "GET" };

@id("extra/469")
permit (principal in Substrate::Atespace::"team-x469",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x469")
when { context.tls && context.method == "GET" };

@id("extra/470")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x470")
when { context.tls && context.method == "GET" };

@id("extra/471")
permit (principal in Substrate::Atespace::"team-x471",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x471")
when { context.tls && context.method == "GET" };

@id("extra/472")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x472")
when { context.tls && context.method == "GET" };

@id("extra/473")
permit (principal in Substrate::Atespace::"team-x473",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x473")
when { context.tls && context.method == "GET" };

@id("extra/474")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x474")
when { context.tls && context.method == "GET" };

@id("extra/475")
permit (principal in Substrate::Atespace::"team-x475",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x475")
when { context.tls && context.method == "GET" };

@id("extra/476")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x476")
when { context.tls && context.method == "GET" };

@id("extra/477")
permit (principal in Substrate::Atespace::"team-x477",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x477")
when { context.tls && context.method == "GET" };

@id("extra/478")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x478")
when { context.tls && context.method == "GET" };

@id("extra/479")
permit (principal in Substrate::Atespace::"team-x479",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x479")
when { context.tls && context.method == "GET" };

@id("extra/480")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x480")
when { context.tls && context.method == "GET" };

@id("extra/481")
permit (principal in Substrate::Atespace::"team-x481",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x481")
when { context.tls && context.method == "GET" };

@id("extra/482")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x482")
when { context.tls && context.method == "GET" };

@id("extra/483")
permit (principal in Substrate::Atespace::"team-x483",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x483")
when { context.tls && context.method == "GET" };

@id("extra/484")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x484")
when { context.tls && context.method == "GET" };

@id("extra/485")
permit (principal in Substrate::Atespace::"team-x485",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x485")
when { context.tls && context.method == "GET" };

@id("extra/486")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x486")
when { context.tls && context.method == "GET" };

@id("extra/487")
permit (principal in Substrate::Atespace::"team-x487",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x487")
when { context.tls && context.method == "GET" };

@id("extra/488")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x488")
when { context.tls && context.method == "GET" };

@id("extra/489")
permit (principal in Substrate::Atespace::"team-x489",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x489")
when { context.tls && context.method == "GET" };

@id("extra/490")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x490")
when { context.tls && context.method == "GET" };

@id("extra/491")
permit (principal in Substrate::Atespace::"team-x491",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x491")
when { context.tls && context.method == "GET" };

@id("extra/492")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x492")
when { context.tls && context.method == "GET" };

@id("extra/493")
permit (principal in Substrate::Atespace::"team-x493",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x493")
when { context.tls && context.method == "GET" };

@id("extra/494")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x494")
when { context.tls && context.method == "GET" };

@id("extra/495")
permit (principal in Substrate::Atespace::"team-x495",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x495")
when { context.tls && context.method == "GET" };

@id("extra/496")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x496")
when { context.tls && context.method == "GET" };

@id("extra/497")
permit (principal in Substrate::Atespace::"team-x497",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x497")
when { context.tls && context.method == "GET" };

@id("extra/498")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x498")
when { context.tls && context.method == "GET" };

@id("extra/499")
permit (principal in Substrate::Atespace::"team-x499",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x499")
when { context.tls && context.method == "GET" };

@id("extra/500")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x500")
when { context.tls && context.method == "GET" };

@id("extra/501")
permit (principal in Substrate::Atespace::"team-x501",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x501")
when { context.tls && context.method == "GET" };

@id("extra/502")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x502")
when { context.tls && context.method == "GET" };

@id("extra/503")
permit (principal in Substrate::Atespace::"team-x503",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x503")
when { context.tls && context.method == "GET" };

@id("extra/504")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x504")
when { context.tls && context.method == "GET" };

@id("extra/505")
permit (principal in Substrate::Atespace::"team-x505",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x505")
when { context.tls && context.method == "GET" };

@id("extra/506")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x506")
when { context.tls && context.method == "GET" };

@id("extra/507")
permit (principal in Substrate::Atespace::"team-x507",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x507")
when { context.tls && context.method == "GET" };

@id("extra/508")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x508")
when { context.tls && context.method == "GET" };

@id("extra/509")
permit (principal in Substrate::Atespace::"team-x509",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x509")
when { context.tls && context.method == "GET" };

@id("extra/510")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x510")
when { context.tls && context.method == "GET" };

@id("extra/511")
permit (principal in Substrate::Atespace::"team-x511",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x511")
when { context.tls && context.method == "GET" };

@id("extra/512")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x512")
when { context.tls && context.method == "GET" };

@id("extra/513")
permit (principal in Substrate::Atespace::"team-x513",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x513")
when { context.tls && context.method == "GET" };

@id("extra/514")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x514")
when { context.tls && context.method == "GET" };

@id("extra/515")
permit (principal in Substrate::Atespace::"team-x515",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x515")
when { context.tls && context.method == "GET" };

@id("extra/516")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x516")
when { context.tls && context.method == "GET" };

@id("extra/517")
permit (principal in Substrate::Atespace::"team-x517",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x517")
when { context.tls && context.method == "GET" };

@id("extra/518")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x518")
when { context.tls && context.method == "GET" };

@id("extra/519")
permit (principal in Substrate::Atespace::"team-x519",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x519")
when { context.tls && context.method == "GET" };

@id("extra/520")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x520")
when { context.tls && context.method == "GET" };

@id("extra/521")
permit (principal in Substrate::Atespace::"team-x521",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x521")
when { context.tls && context.method == "GET" };

@id("extra/522")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x522")
when { context.tls && context.method == "GET" };

@id("extra/523")
permit (principal in Substrate::Atespace::"team-x523",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x523")
when { context.tls && context.method == "GET" };

@id("extra/524")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x524")
when { context.tls && context.method == "GET" };

@id("extra/525")
permit (principal in Substrate::Atespace::"team-x525",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x525")
when { context.tls && context.method == "GET" };

@id("extra/526")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x526")
when { context.tls && context.method == "GET" };

@id("extra/527")
permit (principal in Substrate::Atespace::"team-x527",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x527")
when { context.tls && context.method == "GET" };

@id("extra/528")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x528")
when { context.tls && context.method == "GET" };

@id("extra/529")
permit (principal in Substrate::Atespace::"team-x529",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x529")
when { context.tls && context.method == "GET" };

@id("extra/530")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x530")
when { context.tls && context.method == "GET" };

@id("extra/531")
permit (principal in Substrate::Atespace::"team-x531",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x531")
when { context.tls && context.method == "GET" };

@id("extra/532")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x532")
when { context.tls && context.method == "GET" };

@id("extra/533")
permit (principal in Substrate::Atespace::"team-x533",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x533")
when { context.tls && context.method == "GET" };

@id("extra/534")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x534")
when { context.tls && context.method == "GET" };

@id("extra/535")
permit (principal in Substrate::Atespace::"team-x535",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x535")
when { context.tls && context.method == "GET" };

@id("extra/536")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x536")
when { context.tls && context.method == "GET" };

@id("extra/537")
permit (principal in Substrate::Atespace::"team-x537",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x537")
when { context.tls && context.method == "GET" };

@id("extra/538")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x538")
when { context.tls && context.method == "GET" };

@id("extra/539")
permit (principal in Substrate::Atespace::"team-x539",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x539")
when { context.tls && context.method == "GET" };

@id("extra/540")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x540")
when { context.tls && context.method == "GET" };

@id("extra/541")
permit (principal in Substrate::Atespace::"team-x541",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x541")
when { context.tls && context.method == "GET" };

@id("extra/542")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x542")
when { context.tls && context.method == "GET" };

@id("extra/543")
permit (principal in Substrate::Atespace::"team-x543",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x543")
when { context.tls && context.method == "GET" };

@id("extra/544")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x544")
when { context.tls && context.method == "GET" };

@id("extra/545")
permit (principal in Substrate::Atespace::"team-x545",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x545")
when { context.tls && context.method == "GET" };

@id("extra/546")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x546")
when { context.tls && context.method == "GET" };

@id("extra/547")
permit (principal in Substrate::Atespace::"team-x547",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x547")
when { context.tls && context.method == "GET" };

@id("extra/548")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x548")
when { context.tls && context.method == "GET" };

@id("extra/549")
permit (principal in Substrate::Atespace::"team-x549",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x549")
when { context.tls && context.method == "GET" };

@id("extra/550")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x550")
when { context.tls && context.method == "GET" };

@id("extra/551")
permit (principal in Substrate::Atespace::"team-x551",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x551")
when { context.tls && context.method == "GET" };

@id("extra/552")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x552")
when { context.tls && context.method == "GET" };

@id("extra/553")
permit (principal in Substrate::Atespace::"team-x553",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x553")
when { context.tls && context.method == "GET" };

@id("extra/554")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x554")
when { context.tls && context.method == "GET" };

@id("extra/555")
permit (principal in Substrate::Atespace::"team-x555",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x555")
when { context.tls && context.method == "GET" };

@id("extra/556")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x556")
when { context.tls && context.method == "GET" };

@id("extra/557")
permit (principal in Substrate::Atespace::"team-x557",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x557")
when { context.tls && context.method == "GET" };

@id("extra/558")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x558")
when { context.tls && context.method == "GET" };

@id("extra/559")
permit (principal in Substrate::Atespace::"team-x559",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x559")
when { context.tls && context.method == "GET" };

@id("extra/560")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x560")
when { context.tls && context.method == "GET" };

@id("extra/561")
permit (principal in Substrate::Atespace::"team-x561",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x561")
when { context.tls && context.method == "GET" };

@id("extra/562")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x562")
when { context.tls && context.method == "GET" };

@id("extra/563")
permit (principal in Substrate::Atespace::"team-x563",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x563")
when { context.tls && context.method == "GET" };

@id("extra/564")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x564")
when { context.tls && context.method == "GET" };

@id("extra/565")
permit (principal in Substrate::Atespace::"team-x565",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x565")
when { context.tls && context.method == "GET" };

@id("extra/566")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x566")
when { context.tls && context.method == "GET" };

@id("extra/567")
permit (principal in Substrate::Atespace::"team-x567",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x567")
when { context.tls && context.method == "GET" };

@id("extra/568")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x568")
when { context.tls && context.method == "GET" };

@id("extra/569")
permit (principal in Substrate::Atespace::"team-x569",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x569")
when { context.tls && context.method == "GET" };

@id("extra/570")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x570")
when { context.tls && context.method == "GET" };

@id("extra/571")
permit (principal in Substrate::Atespace::"team-x571",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x571")
when { context.tls && context.method == "GET" };

@id("extra/572")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x572")
when { context.tls && context.method == "GET" };

@id("extra/573")
permit (principal in Substrate::Atespace::"team-x573",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x573")
when { context.tls && context.method == "GET" };

@id("extra/574")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x574")
when { context.tls && context.method == "GET" };

@id("extra/575")
permit (principal in Substrate::Atespace::"team-x575",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x575")
when { context.tls && context.method == "GET" };

@id("extra/576")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x576")
when { context.tls && context.method == "GET" };

@id("extra/577")
permit (principal in Substrate::Atespace::"team-x577",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x577")
when { context.tls && context.method == "GET" };

@id("extra/578")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x578")
when { context.tls && context.method == "GET" };

@id("extra/579")
permit (principal in Substrate::Atespace::"team-x579",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x579")
when { context.tls && context.method == "GET" };

@id("extra/580")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x580")
when { context.tls && context.method == "GET" };

@id("extra/581")
permit (principal in Substrate::Atespace::"team-x581",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x581")
when { context.tls && context.method == "GET" };

@id("extra/582")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x582")
when { context.tls && context.method == "GET" };

@id("extra/583")
permit (principal in Substrate::Atespace::"team-x583",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x583")
when { context.tls && context.method == "GET" };

@id("extra/584")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x584")
when { context.tls && context.method == "GET" };

@id("extra/585")
permit (principal in Substrate::Atespace::"team-x585",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x585")
when { context.tls && context.method == "GET" };

@id("extra/586")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x586")
when { context.tls && context.method == "GET" };

@id("extra/587")
permit (principal in Substrate::Atespace::"team-x587",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x587")
when { context.tls && context.method == "GET" };

@id("extra/588")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x588")
when { context.tls && context.method == "GET" };

@id("extra/589")
permit (principal in Substrate::Atespace::"team-x589",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x589")
when { context.tls && context.method == "GET" };

@id("extra/590")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x590")
when { context.tls && context.method == "GET" };

@id("extra/591")
permit (principal in Substrate::Atespace::"team-x591",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x591")
when { context.tls && context.method == "GET" };

@id("extra/592")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x592")
when { context.tls && context.method == "GET" };

@id("extra/593")
permit (principal in Substrate::Atespace::"team-x593",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x593")
when { context.tls && context.method == "GET" };

@id("extra/594")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x594")
when { context.tls && context.method == "GET" };

@id("extra/595")
permit (principal in Substrate::Atespace::"team-x595",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x595")
when { context.tls && context.method == "GET" };

@id("extra/596")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x596")
when { context.tls && context.method == "GET" };

@id("extra/597")
permit (principal in Substrate::Atespace::"team-x597",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x597")
when { context.tls && context.method == "GET" };

@id("extra/598")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x598")
when { context.tls && context.method == "GET" };

@id("extra/599")
permit (principal in Substrate::Atespace::"team-x599",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x599")
when { context.tls && context.method == "GET" };

@id("extra/600")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x600")
when { context.tls && context.method == "GET" };

@id("extra/601")
permit (principal in Substrate::Atespace::"team-x601",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x601")
when { context.tls && context.method == "GET" };

@id("extra/602")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x602")
when { context.tls && context.method == "GET" };

@id("extra/603")
permit (principal in Substrate::Atespace::"team-x603",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x603")
when { context.tls && context.method == "GET" };

@id("extra/604")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x604")
when { context.tls && context.method == "GET" };

@id("extra/605")
permit (principal in Substrate::Atespace::"team-x605",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x605")
when { context.tls && context.method == "GET" };

@id("extra/606")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x606")
when { context.tls && context.method == "GET" };

@id("extra/607")
permit (principal in Substrate::Atespace::"team-x607",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x607")
when { context.tls && context.method == "GET" };

@id("extra/608")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x608")
when { context.tls && context.method == "GET" };

@id("extra/609")
permit (principal in Substrate::Atespace::"team-x609",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x609")
when { context.tls && context.method == "GET" };

@id("extra/610")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x610")
when { context.tls && context.method == "GET" };

@id("extra/611")
permit (principal in Substrate::Atespace::"team-x611",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x611")
when { context.tls && context.method == "GET" };

@id("extra/612")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x612")
when { context.tls && context.method == "GET" };

@id("extra/613")
permit (principal in Substrate::Atespace::"team-x613",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x613")
when { context.tls && context.method == "GET" };

@id("extra/614")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x614")
when { context.tls && context.method == "GET" };

@id("extra/615")
permit (principal in Substrate::Atespace::"team-x615",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x615")
when { context.tls && context.method == "GET" };

@id("extra/616")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x616")
when { context.tls && context.method == "GET" };

@id("extra/617")
permit (principal in Substrate::Atespace::"team-x617",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x617")
when { context.tls && context.method == "GET" };

@id("extra/618")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x618")
when { context.tls && context.method == "GET" };

@id("extra/619")
permit (principal in Substrate::Atespace::"team-x619",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x619")
when { context.tls && context.method == "GET" };

@id("extra/620")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x620")
when { context.tls && context.method == "GET" };

@id("extra/621")
permit (principal in Substrate::Atespace::"team-x621",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x621")
when { context.tls && context.method == "GET" };

@id("extra/622")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x622")
when { context.tls && context.method == "GET" };

@id("extra/623")
permit (principal in Substrate::Atespace::"team-x623",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x623")
when { context.tls && context.method == "GET" };

@id("extra/624")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x624")
when { context.tls && context.method == "GET" };

@id("extra/625")
permit (principal in Substrate::Atespace::"team-x625",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x625")
when { context.tls && context.method == "GET" };

@id("extra/626")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x626")
when { context.tls && context.method == "GET" };

@id("extra/627")
permit (principal in Substrate::Atespace::"team-x627",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x627")
when { context.tls && context.method == "GET" };

@id("extra/628")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x628")
when { context.tls && context.method == "GET" };

@id("extra/629")
permit (principal in Substrate::Atespace::"team-x629",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x629")
when { context.tls && context.method == "GET" };

@id("extra/630")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x630")
when { context.tls && context.method == "GET" };

@id("extra/631")
permit (principal in Substrate::Atespace::"team-x631",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x631")
when { context.tls && context.method == "GET" };

@id("extra/632")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x632")
when { context.tls && context.method == "GET" };

@id("extra/633")
permit (principal in Substrate::Atespace::"team-x633",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x633")
when { context.tls && context.method == "GET" };

@id("extra/634")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x634")
when { context.tls && context.method == "GET" };

@id("extra/635")
permit (principal in Substrate::Atespace::"team-x635",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x635")
when { context.tls && context.method == "GET" };

@id("extra/636")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x636")
when { context.tls && context.method == "GET" };

@id("extra/637")
permit (principal in Substrate::Atespace::"team-x637",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x637")
when { context.tls && context.method == "GET" };

@id("extra/638")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x638")
when { context.tls && context.method == "GET" };

@id("extra/639")
permit (principal in Substrate::Atespace::"team-x639",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x639")
when { context.tls && context.method == "GET" };

@id("extra/640")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x640")
when { context.tls && context.method == "GET" };

@id("extra/641")
permit (principal in Substrate::Atespace::"team-x641",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x641")
when { context.tls && context.method == "GET" };

@id("extra/642")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x642")
when { context.tls && context.method == "GET" };

@id("extra/643")
permit (principal in Substrate::Atespace::"team-x643",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x643")
when { context.tls && context.method == "GET" };

@id("extra/644")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x644")
when { context.tls && context.method == "GET" };

@id("extra/645")
permit (principal in Substrate::Atespace::"team-x645",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x645")
when { context.tls && context.method == "GET" };

@id("extra/646")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x646")
when { context.tls && context.method == "GET" };

@id("extra/647")
permit (principal in Substrate::Atespace::"team-x647",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x647")
when { context.tls && context.method == "GET" };

@id("extra/648")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x648")
when { context.tls && context.method == "GET" };

@id("extra/649")
permit (principal in Substrate::Atespace::"team-x649",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x649")
when { context.tls && context.method == "GET" };

@id("extra/650")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x650")
when { context.tls && context.method == "GET" };

@id("extra/651")
permit (principal in Substrate::Atespace::"team-x651",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x651")
when { context.tls && context.method == "GET" };

@id("extra/652")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x652")
when { context.tls && context.method == "GET" };

@id("extra/653")
permit (principal in Substrate::Atespace::"team-x653",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x653")
when { context.tls && context.method == "GET" };

@id("extra/654")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x654")
when { context.tls && context.method == "GET" };

@id("extra/655")
permit (principal in Substrate::Atespace::"team-x655",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x655")
when { context.tls && context.method == "GET" };

@id("extra/656")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x656")
when { context.tls && context.method == "GET" };

@id("extra/657")
permit (principal in Substrate::Atespace::"team-x657",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x657")
when { context.tls && context.method == "GET" };

@id("extra/658")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x658")
when { context.tls && context.method == "GET" };

@id("extra/659")
permit (principal in Substrate::Atespace::"team-x659",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x659")
when { context.tls && context.method == "GET" };

@id("extra/660")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x660")
when { context.tls && context.method == "GET" };

@id("extra/661")
permit (principal in Substrate::Atespace::"team-x661",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x661")
when { context.tls && context.method == "GET" };

@id("extra/662")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x662")
when { context.tls && context.method == "GET" };

@id("extra/663")
permit (principal in Substrate::Atespace::"team-x663",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x663")
when { context.tls && context.method == "GET" };

@id("extra/664")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x664")
when { context.tls && context.method == "GET" };

@id("extra/665")
permit (principal in Substrate::Atespace::"team-x665",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x665")
when { context.tls && context.method == "GET" };

@id("extra/666")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x666")
when { context.tls && context.method == "GET" };

@id("extra/667")
permit (principal in Substrate::Atespace::"team-x667",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x667")
when { context.tls && context.method == "GET" };

@id("extra/668")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x668")
when { context.tls && context.method == "GET" };

@id("extra/669")
permit (principal in Substrate::Atespace::"team-x669",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x669")
when { context.tls && context.method == "GET" };

@id("extra/670")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x670")
when { context.tls && context.method == "GET" };

@id("extra/671")
permit (principal in Substrate::Atespace::"team-x671",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x671")
when { context.tls && context.method == "GET" };

@id("extra/672")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x672")
when { context.tls && context.method == "GET" };

@id("extra/673")
permit (principal in Substrate::Atespace::"team-x673",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x673")
when { context.tls && context.method == "GET" };

@id("extra/674")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x674")
when { context.tls && context.method == "GET" };

@id("extra/675")
permit (principal in Substrate::Atespace::"team-x675",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x675")
when { context.tls && context.method == "GET" };

@id("extra/676")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x676")
when { context.tls && context.method == "GET" };

@id("extra/677")
permit (principal in Substrate::Atespace::"team-x677",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x677")
when { context.tls && context.method == "GET" };

@id("extra/678")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x678")
when { context.tls && context.method == "GET" };

@id("extra/679")
permit (principal in Substrate::Atespace::"team-x679",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x679")
when { context.tls && context.method == "GET" };

@id("extra/680")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x680")
when { context.tls && context.method == "GET" };

@id("extra/681")
permit (principal in Substrate::Atespace::"team-x681",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x681")
when { context.tls && context.method == "GET" };

@id("extra/682")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x682")
when { context.tls && context.method == "GET" };

@id("extra/683")
permit (principal in Substrate::Atespace::"team-x683",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x683")
when { context.tls && context.method == "GET" };

@id("extra/684")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x684")
when { context.tls && context.method == "GET" };

@id("extra/685")
permit (principal in Substrate::Atespace::"team-x685",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x685")
when { context.tls && context.method == "GET" };

@id("extra/686")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x686")
when { context.tls && context.method == "GET" };

@id("extra/687")
permit (principal in Substrate::Atespace::"team-x687",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x687")
when { context.tls && context.method == "GET" };

@id("extra/688")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x688")
when { context.tls && context.method == "GET" };

@id("extra/689")
permit (principal in Substrate::Atespace::"team-x689",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x689")
when { context.tls && context.method == "GET" };

@id("extra/690")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x690")
when { context.tls && context.method == "GET" };

@id("extra/691")
permit (principal in Substrate::Atespace::"team-x691",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x691")
when { context.tls && context.method == "GET" };

@id("extra/692")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x692")
when { context.tls && context.method == "GET" };

@id("extra/693")
permit (principal in Substrate::Atespace::"team-x693",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x693")
when { context.tls && context.method == "GET" };

@id("extra/694")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x694")
when { context.tls && context.method == "GET" };

@id("extra/695")
permit (principal in Substrate::Atespace::"team-x695",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x695")
when { context.tls && context.method == "GET" };

@id("extra/696")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x696")
when { context.tls && context.method == "GET" };

@id("extra/697")
permit (principal in Substrate::Atespace::"team-x697",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x697")
when { context.tls && context.method == "GET" };

@id("extra/698")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x698")
when { context.tls && context.method == "GET" };

@id("extra/699")
permit (principal in Substrate::Atespace::"team-x699",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x699")
when { context.tls && context.method == "GET" };

@id("extra/700")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x700")
when { context.tls && context.method == "GET" };

@id("extra/701")
permit (principal in Substrate::Atespace::"team-x701",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x701")
when { context.tls && context.method == "GET" };

@id("extra/702")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x702")
when { context.tls && context.method == "GET" };

@id("extra/703")
permit (principal in Substrate::Atespace::"team-x703",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x703")
when { context.tls && context.method == "GET" };

@id("extra/704")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x704")
when { context.tls && context.method == "GET" };

@id("extra/705")
permit (principal in Substrate::Atespace::"team-x705",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x705")
when { context.tls && context.method == "GET" };

@id("extra/706")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x706")
when { context.tls && context.method == "GET" };

@id("extra/707")
permit (principal in Substrate::Atespace::"team-x707",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x707")
when { context.tls && context.method == "GET" };

@id("extra/708")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x708")
when { context.tls && context.method == "GET" };

@id("extra/709")
permit (principal in Substrate::Atespace::"team-x709",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x709")
when { context.tls && context.method == "GET" };

@id("extra/710")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x710")
when { context.tls && context.method == "GET" };

@id("extra/711")
permit (principal in Substrate::Atespace::"team-x711",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x711")
when { context.tls && context.method == "GET" };

@id("extra/712")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x712")
when { context.tls && context.method == "GET" };

@id("extra/713")
permit (principal in Substrate::Atespace::"team-x713",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x713")
when { context.tls && context.method == "GET" };

@id("extra/714")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x714")
when { context.tls && context.method == "GET" };

@id("extra/715")
permit (principal in Substrate::Atespace::"team-x715",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x715")
when { context.tls && context.method == "GET" };

@id("extra/716")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x716")
when { context.tls && context.method == "GET" };

@id("extra/717")
permit (principal in Substrate::Atespace::"team-x717",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x717")
when { context.tls && context.method == "GET" };

@id("extra/718")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x718")
when { context.tls && context.method == "GET" };

@id("extra/719")
permit (principal in Substrate::Atespace::"team-x719",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x719")
when { context.tls && context.method == "GET" };

@id("extra/720")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x720")
when { context.tls && context.method == "GET" };

@id("extra/721")
permit (principal in Substrate::Atespace::"team-x721",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x721")
when { context.tls && context.method == "GET" };

@id("extra/722")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x722")
when { context.tls && context.method == "GET" };

@id("extra/723")
permit (principal in Substrate::Atespace::"team-x723",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x723")
when { context.tls && context.method == "GET" };

@id("extra/724")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x724")
when { context.tls && context.method == "GET" };

@id("extra/725")
permit (principal in Substrate::Atespace::"team-x725",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x725")
when { context.tls && context.method == "GET" };

@id("extra/726")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x726")
when { context.tls && context.method == "GET" };

@id("extra/727")
permit (principal in Substrate::Atespace::"team-x727",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x727")
when { context.tls && context.method == "GET" };

@id("extra/728")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x728")
when { context.tls && context.method == "GET" };

@id("extra/729")
permit (principal in Substrate::Atespace::"team-x729",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x729")
when { context.tls && context.method == "GET" };

@id("extra/730")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x730")
when { context.tls && context.method == "GET" };

@id("extra/731")
permit (principal in Substrate::Atespace::"team-x731",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x731")
when { context.tls && context.method == "GET" };

@id("extra/732")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x732")
when { context.tls && context.method == "GET" };

@id("extra/733")
permit (principal in Substrate::Atespace::"team-x733",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x733")
when { context.tls && context.method == "GET" };

@id("extra/734")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x734")
when { context.tls && context.method == "GET" };

@id("extra/735")
permit (principal in Substrate::Atespace::"team-x735",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x735")
when { context.tls && context.method == "GET" };

@id("extra/736")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x736")
when { context.tls && context.method == "GET" };

@id("extra/737")
permit (principal in Substrate::Atespace::"team-x737",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x737")
when { context.tls && context.method == "GET" };

@id("extra/738")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x738")
when { context.tls && context.method == "GET" };

@id("extra/739")
permit (principal in Substrate::Atespace::"team-x739",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x739")
when { context.tls && context.method == "GET" };

@id("extra/740")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x740")
when { context.tls && context.method == "GET" };

@id("extra/741")
permit (principal in Substrate::Atespace::"team-x741",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x741")
when { context.tls && context.method == "GET" };

@id("extra/742")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x742")
when { context.tls && context.method == "GET" };

@id("extra/743")
permit (principal in Substrate::Atespace::"team-x743",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x743")
when { context.tls && context.method == "GET" };

@id("extra/744")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x744")
when { context.tls && context.method == "GET" };

@id("extra/745")
permit (principal in Substrate::Atespace::"team-x745",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x745")
when { context.tls && context.method == "GET" };

@id("extra/746")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x746")
when { context.tls && context.method == "GET" };

@id("extra/747")
permit (principal in Substrate::Atespace::"team-x747",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x747")
when { context.tls && context.method == "GET" };

@id("extra/748")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x748")
when { context.tls && context.method == "GET" };

@id("extra/749")
permit (principal in Substrate::Atespace::"team-x749",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x749")
when { context.tls && context.method == "GET" };

@id("extra/750")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x750")
when { context.tls && context.method == "GET" };

@id("extra/751")
permit (principal in Substrate::Atespace::"team-x751",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x751")
when { context.tls && context.method == "GET" };

@id("extra/752")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x752")
when { context.tls && context.method == "GET" };

@id("extra/753")
permit (principal in Substrate::Atespace::"team-x753",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x753")
when { context.tls && context.method == "GET" };

@id("extra/754")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x754")
when { context.tls && context.method == "GET" };

@id("extra/755")
permit (principal in Substrate::Atespace::"team-x755",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x755")
when { context.tls && context.method == "GET" };

@id("extra/756")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x756")
when { context.tls && context.method == "GET" };

@id("extra/757")
permit (principal in Substrate::Atespace::"team-x757",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x757")
when { context.tls && context.method == "GET" };

@id("extra/758")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x758")
when { context.tls && context.method == "GET" };

@id("extra/759")
permit (principal in Substrate::Atespace::"team-x759",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x759")
when { context.tls && context.method == "GET" };

@id("extra/760")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x760")
when { context.tls && context.method == "GET" };

@id("extra/761")
permit (principal in Substrate::Atespace::"team-x761",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x761")
when { context.tls && context.method == "GET" };

@id("extra/762")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x762")
when { context.tls && context.method == "GET" };

@id("extra/763")
permit (principal in Substrate::Atespace::"team-x763",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x763")
when { context.tls && context.method == "GET" };

@id("extra/764")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x764")
when { context.tls && context.method == "GET" };

@id("extra/765")
permit (principal in Substrate::Atespace::"team-x765",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x765")
when { context.tls && context.method == "GET" };

@id("extra/766")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x766")
when { context.tls && context.method == "GET" };

@id("extra/767")
permit (principal in Substrate::Atespace::"team-x767",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x767")
when { context.tls && context.method == "GET" };

@id("extra/768")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x768")
when { context.tls && context.method == "GET" };

@id("extra/769")
permit (principal in Substrate::Atespace::"team-x769",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x769")
when { context.tls && context.method == "GET" };

@id("extra/770")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x770")
when { context.tls && context.method == "GET" };

@id("extra/771")
permit (principal in Substrate::Atespace::"team-x771",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x771")
when { context.tls && context.method == "GET" };

@id("extra/772")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x772")
when { context.tls && context.method == "GET" };

@id("extra/773")
permit (principal in Substrate::Atespace::"team-x773",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x773")
when { context.tls && context.method == "GET" };

@id("extra/774")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x774")
when { context.tls && context.method == "GET" };

@id("extra/775")
permit (principal in Substrate::Atespace::"team-x775",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x775")
when { context.tls && context.method == "GET" };

@id("extra/776")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x776")
when { context.tls && context.method == "GET" };

@id("extra/777")
permit (principal in Substrate::Atespace::"team-x777",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x777")
when { context.tls && context.method == "GET" };

@id("extra/778")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x778")
when { context.tls && context.method == "GET" };

@id("extra/779")
permit (principal in Substrate::Atespace::"team-x779",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x779")
when { context.tls && context.method == "GET" };

@id("extra/780")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x780")
when { context.tls && context.method == "GET" };

@id("extra/781")
permit (principal in Substrate::Atespace::"team-x781",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x781")
when { context.tls && context.method == "GET" };

@id("extra/782")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x782")
when { context.tls && context.method == "GET" };

@id("extra/783")
permit (principal in Substrate::Atespace::"team-x783",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x783")
when { context.tls && context.method == "GET" };

@id("extra/784")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x784")
when { context.tls && context.method == "GET" };

@id("extra/785")
permit (principal in Substrate::Atespace::"team-x785",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x785")
when { context.tls && context.method == "GET" };

@id("extra/786")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x786")
when { context.tls && context.method == "GET" };

@id("extra/787")
permit (principal in Substrate::Atespace::"team-x787",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x787")
when { context.tls && context.method == "GET" };

@id("extra/788")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x788")
when { context.tls && context.method == "GET" };

@id("extra/789")
permit (principal in Substrate::Atespace::"team-x789",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x789")
when { context.tls && context.method == "GET" };

@id("extra/790")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x790")
when { context.tls && context.method == "GET" };

@id("extra/791")
permit (principal in Substrate::Atespace::"team-x791",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x791")
when { context.tls && context.method == "GET" };

@id("extra/792")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x792")
when { context.tls && context.method == "GET" };

@id("extra/793")
permit (principal in Substrate::Atespace::"team-x793",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x793")
when { context.tls && context.method == "GET" };

@id("extra/794")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x794")
when { context.tls && context.method == "GET" };

@id("extra/795")
permit (principal in Substrate::Atespace::"team-x795",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x795")
when { context.tls && context.method == "GET" };

@id("extra/796")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x796")
when { context.tls && context.method == "GET" };

@id("extra/797")
permit (principal in Substrate::Atespace::"team-x797",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x797")
when { context.tls && context.method == "GET" };

@id("extra/798")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x798")
when { context.tls && context.method == "GET" };

@id("extra/799")
permit (principal in Substrate::Atespace::"team-x799",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x799")
when { context.tls && context.method == "GET" };

@id("extra/800")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x800")
when { context.tls && context.method == "GET" };

@id("extra/801")
permit (principal in Substrate::Atespace::"team-x801",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x801")
when { context.tls && context.method == "GET" };

@id("extra/802")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x802")
when { context.tls && context.method == "GET" };

@id("extra/803")
permit (principal in Substrate::Atespace::"team-x803",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x803")
when { context.tls && context.method == "GET" };

@id("extra/804")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x804")
when { context.tls && context.method == "GET" };

@id("extra/805")
permit (principal in Substrate::Atespace::"team-x805",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x805")
when { context.tls && context.method == "GET" };

@id("extra/806")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x806")
when { context.tls && context.method == "GET" };

@id("extra/807")
permit (principal in Substrate::Atespace::"team-x807",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x807")
when { context.tls && context.method == "GET" };

@id("extra/808")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x808")
when { context.tls && context.method == "GET" };

@id("extra/809")
permit (principal in Substrate::Atespace::"team-x809",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x809")
when { context.tls && context.method == "GET" };

@id("extra/810")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x810")
when { context.tls && context.method == "GET" };

@id("extra/811")
permit (principal in Substrate::Atespace::"team-x811",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x811")
when { context.tls && context.method == "GET" };

@id("extra/812")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x812")
when { context.tls && context.method == "GET" };

@id("extra/813")
permit (principal in Substrate::Atespace::"team-x813",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x813")
when { context.tls && context.method == "GET" };

@id("extra/814")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x814")
when { context.tls && context.method == "GET" };

@id("extra/815")
permit (principal in Substrate::Atespace::"team-x815",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x815")
when { context.tls && context.method == "GET" };

@id("extra/816")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x816")
when { context.tls && context.method == "GET" };

@id("extra/817")
permit (principal in Substrate::Atespace::"team-x817",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x817")
when { context.tls && context.method == "GET" };

@id("extra/818")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x818")
when { context.tls && context.method == "GET" };

@id("extra/819")
permit (principal in Substrate::Atespace::"team-x819",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x819")
when { context.tls && context.method == "GET" };

@id("extra/820")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x820")
when { context.tls && context.method == "GET" };

@id("extra/821")
permit (principal in Substrate::Atespace::"team-x821",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x821")
when { context.tls && context.method == "GET" };

@id("extra/822")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x822")
when { context.tls && context.method == "GET" };

@id("extra/823")
permit (principal in Substrate::Atespace::"team-x823",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x823")
when { context.tls && context.method == "GET" };

@id("extra/824")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x824")
when { context.tls && context.method == "GET" };

@id("extra/825")
permit (principal in Substrate::Atespace::"team-x825",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x825")
when { context.tls && context.method == "GET" };

@id("extra/826")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x826")
when { context.tls && context.method == "GET" };

@id("extra/827")
permit (principal in Substrate::Atespace::"team-x827",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x827")
when { context.tls && context.method == "GET" };

@id("extra/828")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x828")
when { context.tls && context.method == "GET" };

@id("extra/829")
permit (principal in Substrate::Atespace::"team-x829",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x829")
when { context.tls && context.method == "GET" };

@id("extra/830")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x830")
when { context.tls && context.method == "GET" };

@id("extra/831")
permit (principal in Substrate::Atespace::"team-x831",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x831")
when { context.tls && context.method == "GET" };

@id("extra/832")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x832")
when { context.tls && context.method == "GET" };

@id("extra/833")
permit (principal in Substrate::Atespace::"team-x833",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x833")
when { context.tls && context.method == "GET" };

@id("extra/834")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x834")
when { context.tls && context.method == "GET" };

@id("extra/835")
permit (principal in Substrate::Atespace::"team-x835",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x835")
when { context.tls && context.method == "GET" };

@id("extra/836")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x836")
when { context.tls && context.method == "GET" };

@id("extra/837")
permit (principal in Substrate::Atespace::"team-x837",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x837")
when { context.tls && context.method == "GET" };

@id("extra/838")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x838")
when { context.tls && context.method == "GET" };

@id("extra/839")
permit (principal in Substrate::Atespace::"team-x839",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x839")
when { context.tls && context.method == "GET" };

@id("extra/840")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x840")
when { context.tls && context.method == "GET" };

@id("extra/841")
permit (principal in Substrate::Atespace::"team-x841",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x841")
when { context.tls && context.method == "GET" };

@id("extra/842")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x842")
when { context.tls && context.method == "GET" };

@id("extra/843")
permit (principal in Substrate::Atespace::"team-x843",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x843")
when { context.tls && context.method == "GET" };

@id("extra/844")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x844")
when { context.tls && context.method == "GET" };

@id("extra/845")
permit (principal in Substrate::Atespace::"team-x845",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x845")
when { context.tls && context.method == "GET" };

@id("extra/846")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x846")
when { context.tls && context.method == "GET" };

@id("extra/847")
permit (principal in Substrate::Atespace::"team-x847",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x847")
when { context.tls && context.method == "GET" };

@id("extra/848")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x848")
when { context.tls && context.method == "GET" };

@id("extra/849")
permit (principal in Substrate::Atespace::"team-x849",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x849")
when { context.tls && context.method == "GET" };

@id("extra/850")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x850")
when { context.tls && context.method == "GET" };

@id("extra/851")
permit (principal in Substrate::Atespace::"team-x851",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x851")
when { context.tls && context.method == "GET" };

@id("extra/852")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x852")
when { context.tls && context.method == "GET" };

@id("extra/853")
permit (principal in Substrate::Atespace::"team-x853",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x853")
when { context.tls && context.method == "GET" };

@id("extra/854")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x854")
when { context.tls && context.method == "GET" };

@id("extra/855")
permit (principal in Substrate::Atespace::"team-x855",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x855")
when { context.tls && context.method == "GET" };

@id("extra/856")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x856")
when { context.tls && context.method == "GET" };

@id("extra/857")
permit (principal in Substrate::Atespace::"team-x857",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x857")
when { context.tls && context.method == "GET" };

@id("extra/858")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x858")
when { context.tls && context.method == "GET" };

@id("extra/859")
permit (principal in Substrate::Atespace::"team-x859",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x859")
when { context.tls && context.method == "GET" };

@id("extra/860")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x860")
when { context.tls && context.method == "GET" };

@id("extra/861")
permit (principal in Substrate::Atespace::"team-x861",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x861")
when { context.tls && context.method == "GET" };

@id("extra/862")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x862")
when { context.tls && context.method == "GET" };

@id("extra/863")
permit (principal in Substrate::Atespace::"team-x863",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x863")
when { context.tls && context.method == "GET" };

@id("extra/864")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x864")
when { context.tls && context.method == "GET" };

@id("extra/865")
permit (principal in Substrate::Atespace::"team-x865",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x865")
when { context.tls && context.method == "GET" };

@id("extra/866")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x866")
when { context.tls && context.method == "GET" };

@id("extra/867")
permit (principal in Substrate::Atespace::"team-x867",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x867")
when { context.tls && context.method == "GET" };

@id("extra/868")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x868")
when { context.tls && context.method == "GET" };

@id("extra/869")
permit (principal in Substrate::Atespace::"team-x869",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x869")
when { context.tls && context.method == "GET" };

@id("extra/870")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x870")
when { context.tls && context.method == "GET" };

@id("extra/871")
permit (principal in Substrate::Atespace::"team-x871",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x871")
when { context.tls && context.method == "GET" };

@id("extra/872")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x872")
when { context.tls && context.method == "GET" };

@id("extra/873")
permit (principal in Substrate::Atespace::"team-x873",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x873")
when { context.tls && context.method == "GET" };

@id("extra/874")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x874")
when { context.tls && context.method == "GET" };

@id("extra/875")
permit (principal in Substrate::Atespace::"team-x875",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x875")
when { context.tls && context.method == "GET" };

@id("extra/876")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x876")
when { context.tls && context.method == "GET" };

@id("extra/877")
permit (principal in Substrate::Atespace::"team-x877",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x877")
when { context.tls && context.method == "GET" };

@id("extra/878")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x878")
when { context.tls && context.method == "GET" };

@id("extra/879")
permit (principal in Substrate::Atespace::"team-x879",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x879")
when { context.tls && context.method == "GET" };

@id("extra/880")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x880")
when { context.tls && context.method == "GET" };

@id("extra/881")
permit (principal in Substrate::Atespace::"team-x881",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x881")
when { context.tls && context.method == "GET" };

@id("extra/882")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x882")
when { context.tls && context.method == "GET" };

@id("extra/883")
permit (principal in Substrate::Atespace::"team-x883",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x883")
when { context.tls && context.method == "GET" };

@id("extra/884")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x884")
when { context.tls && context.method == "GET" };

@id("extra/885")
permit (principal in Substrate::Atespace::"team-x885",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x885")
when { context.tls && context.method == "GET" };

@id("extra/886")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x886")
when { context.tls && context.method == "GET" };

@id("extra/887")
permit (principal in Substrate::Atespace::"team-x887",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x887")
when { context.tls && context.method == "GET" };

@id("extra/888")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x888")
when { context.tls && context.method == "GET" };

@id("extra/889")
permit (principal in Substrate::Atespace::"team-x889",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x889")
when { context.tls && context.method == "GET" };

@id("extra/890")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x890")
when { context.tls && context.method == "GET" };

@id("extra/891")
permit (principal in Substrate::Atespace::"team-x891",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x891")
when { context.tls && context.method == "GET" };

@id("extra/892")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x892")
when { context.tls && context.method == "GET" };

@id("extra/893")
permit (principal in Substrate::Atespace::"team-x893",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x893")
when { context.tls && context.method == "GET" };

@id("extra/894")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x894")
when { context.tls && context.method == "GET" };

@id("extra/895")
permit (principal in Substrate::Atespace::"team-x895",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x895")
when { context.tls && context.method == "GET" };

@id("extra/896")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x896")
when { context.tls && context.method == "GET" };

@id("extra/897")
permit (principal in Substrate::Atespace::"team-x897",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x897")
when { context.tls && context.method == "GET" };

@id("extra/898")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x898")
when { context.tls && context.method == "GET" };

@id("extra/899")
permit (principal in Substrate::Atespace::"team-x899",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x899")
when { context.tls && context.method == "GET" };

@id("extra/900")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x900")
when { context.tls && context.method == "GET" };

@id("extra/901")
permit (principal in Substrate::Atespace::"team-x901",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x901")
when { context.tls && context.method == "GET" };

@id("extra/902")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x902")
when { context.tls && context.method == "GET" };

@id("extra/903")
permit (principal in Substrate::Atespace::"team-x903",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x903")
when { context.tls && context.method == "GET" };

@id("extra/904")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x904")
when { context.tls && context.method == "GET" };

@id("extra/905")
permit (principal in Substrate::Atespace::"team-x905",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x905")
when { context.tls && context.method == "GET" };

@id("extra/906")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x906")
when { context.tls && context.method == "GET" };

@id("extra/907")
permit (principal in Substrate::Atespace::"team-x907",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x907")
when { context.tls && context.method == "GET" };

@id("extra/908")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x908")
when { context.tls && context.method == "GET" };

@id("extra/909")
permit (principal in Substrate::Atespace::"team-x909",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x909")
when { context.tls && context.method == "GET" };

@id("extra/910")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x910")
when { context.tls && context.method == "GET" };

@id("extra/911")
permit (principal in Substrate::Atespace::"team-x911",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x911")
when { context.tls && context.method == "GET" };

@id("extra/912")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x912")
when { context.tls && context.method == "GET" };

@id("extra/913")
permit (principal in Substrate::Atespace::"team-x913",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x913")
when { context.tls && context.method == "GET" };

@id("extra/914")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x914")
when { context.tls && context.method == "GET" };

@id("extra/915")
permit (principal in Substrate::Atespace::"team-x915",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x915")
when { context.tls && context.method == "GET" };

@id("extra/916")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x916")
when { context.tls && context.method == "GET" };

@id("extra/917")
permit (principal in Substrate::Atespace::"team-x917",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x917")
when { context.tls && context.method == "GET" };

@id("extra/918")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x918")
when { context.tls && context.method == "GET" };

@id("extra/919")
permit (principal in Substrate::Atespace::"team-x919",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x919")
when { context.tls && context.method == "GET" };

@id("extra/920")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x920")
when { context.tls && context.method == "GET" };

@id("extra/921")
permit (principal in Substrate::Atespace::"team-x921",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x921")
when { context.tls && context.method == "GET" };

@id("extra/922")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x922")
when { context.tls && context.method == "GET" };

@id("extra/923")
permit (principal in Substrate::Atespace::"team-x923",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x923")
when { context.tls && context.method == "GET" };

@id("extra/924")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x924")
when { context.tls && context.method == "GET" };

@id("extra/925")
permit (principal in Substrate::Atespace::"team-x925",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x925")
when { context.tls && context.method == "GET" };

@id("extra/926")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x926")
when { context.tls && context.method == "GET" };

@id("extra/927")
permit (principal in Substrate::Atespace::"team-x927",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x927")
when { context.tls && context.method == "GET" };

@id("extra/928")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x928")
when { context.tls && context.method == "GET" };

@id("extra/929")
permit (principal in Substrate::Atespace::"team-x929",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x929")
when { context.tls && context.method == "GET" };

@id("extra/930")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x930")
when { context.tls && context.method == "GET" };

@id("extra/931")
permit (principal in Substrate::Atespace::"team-x931",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x931")
when { context.tls && context.method == "GET" };

@id("extra/932")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x932")
when { context.tls && context.method == "GET" };

@id("extra/933")
permit (principal in Substrate::Atespace::"team-x933",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x933")
when { context.tls && context.method == "GET" };

@id("extra/934")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x934")
when { context.tls && context.method == "GET" };

@id("extra/935")
permit (principal in Substrate::Atespace::"team-x935",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x935")
when { context.tls && context.method == "GET" };

@id("extra/936")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x936")
when { context.tls && context.method == "GET" };

@id("extra/937")
permit (principal in Substrate::Atespace::"team-x937",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x937")
when { context.tls && context.method == "GET" };

@id("extra/938")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x938")
when { context.tls && context.method == "GET" };

@id("extra/939")
permit (principal in Substrate::Atespace::"team-x939",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x939")
when { context.tls && context.method == "GET" };

@id("extra/940")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x940")
when { context.tls && context.method == "GET" };

@id("extra/941")
permit (principal in Substrate::Atespace::"team-x941",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x941")
when { context.tls && context.method == "GET" };

@id("extra/942")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x942")
when { context.tls && context.method == "GET" };

@id("extra/943")
permit (principal in Substrate::Atespace::"team-x943",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x943")
when { context.tls && context.method == "GET" };

@id("extra/944")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x944")
when { context.tls && context.method == "GET" };

@id("extra/945")
permit (principal in Substrate::Atespace::"team-x945",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x945")
when { context.tls && context.method == "GET" };

@id("extra/946")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x946")
when { context.tls && context.method == "GET" };

@id("extra/947")
permit (principal in Substrate::Atespace::"team-x947",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x947")
when { context.tls && context.method == "GET" };

@id("extra/948")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x948")
when { context.tls && context.method == "GET" };

@id("extra/949")
permit (principal in Substrate::Atespace::"team-x949",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x949")
when { context.tls && context.method == "GET" };

@id("extra/950")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x950")
when { context.tls && context.method == "GET" };

@id("extra/951")
permit (principal in Substrate::Atespace::"team-x951",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x951")
when { context.tls && context.method == "GET" };

@id("extra/952")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x952")
when { context.tls && context.method == "GET" };

@id("extra/953")
permit (principal in Substrate::Atespace::"team-x953",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x953")
when { context.tls && context.method == "GET" };

@id("extra/954")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x954")
when { context.tls && context.method == "GET" };

@id("extra/955")
permit (principal in Substrate::Atespace::"team-x955",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x955")
when { context.tls && context.method == "GET" };

@id("extra/956")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x956")
when { context.tls && context.method == "GET" };

@id("extra/957")
permit (principal in Substrate::Atespace::"team-x957",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x957")
when { context.tls && context.method == "GET" };

@id("extra/958")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x958")
when { context.tls && context.method == "GET" };

@id("extra/959")
permit (principal in Substrate::Atespace::"team-x959",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x959")
when { context.tls && context.method == "GET" };

@id("extra/960")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x960")
when { context.tls && context.method == "GET" };

@id("extra/961")
permit (principal in Substrate::Atespace::"team-x961",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x961")
when { context.tls && context.method == "GET" };

@id("extra/962")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x962")
when { context.tls && context.method == "GET" };

@id("extra/963")
permit (principal in Substrate::Atespace::"team-x963",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x963")
when { context.tls && context.method == "GET" };

@id("extra/964")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x964")
when { context.tls && context.method == "GET" };

@id("extra/965")
permit (principal in Substrate::Atespace::"team-x965",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x965")
when { context.tls && context.method == "GET" };

@id("extra/966")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x966")
when { context.tls && context.method == "GET" };

@id("extra/967")
permit (principal in Substrate::Atespace::"team-x967",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x967")
when { context.tls && context.method == "GET" };

@id("extra/968")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x968")
when { context.tls && context.method == "GET" };

@id("extra/969")
permit (principal in Substrate::Atespace::"team-x969",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x969")
when { context.tls && context.method == "GET" };

@id("extra/970")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x970")
when { context.tls && context.method == "GET" };

@id("extra/971")
permit (principal in Substrate::Atespace::"team-x971",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x971")
when { context.tls && context.method == "GET" };

@id("extra/972")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x972")
when { context.tls && context.method == "GET" };

@id("extra/973")
permit (principal in Substrate::Atespace::"team-x973",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x973")
when { context.tls && context.method == "GET" };

@id("extra/974")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x974")
when { context.tls && context.method == "GET" };

@id("extra/975")
permit (principal in Substrate::Atespace::"team-x975",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x975")
when { context.tls && context.method == "GET" };

@id("extra/976")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x976")
when { context.tls && context.method == "GET" };

@id("extra/977")
permit (principal in Substrate::Atespace::"team-x977",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x977")
when { context.tls && context.method == "GET" };

@id("extra/978")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x978")
when { context.tls && context.method == "GET" };

@id("extra/979")
permit (principal in Substrate::Atespace::"team-x979",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x979")
when { context.tls && context.method == "GET" };

@id("extra/980")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x980")
when { context.tls && context.method == "GET" };

@id("extra/981")
permit (principal in Substrate::Atespace::"team-x981",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x981")
when { context.tls && context.method == "GET" };

@id("extra/982")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x982")
when { context.tls && context.method == "GET" };

@id("extra/983")
permit (principal in Substrate::Atespace::"team-x983",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x983")
when { context.tls && context.method == "GET" };

@id("extra/984")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x984")
when { context.tls && context.method == "GET" };

@id("extra/985")
permit (principal in Substrate::Atespace::"team-x985",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x985")
when { context.tls && context.method == "GET" };

@id("extra/986")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x986")
when { context.tls && context.method == "GET" };

@id("extra/987")
permit (principal in Substrate::Atespace::"team-x987",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x987")
when { context.tls && context.method == "GET" };

@id("extra/988")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x988")
when { context.tls && context.method == "GET" };

@id("extra/989")
permit (principal in Substrate::Atespace::"team-x989",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x989")
when { context.tls && context.method == "GET" };

@id("extra/990")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x990")
when { context.tls && context.method == "GET" };

@id("extra/991")
permit (principal in Substrate::Atespace::"team-x991",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x991")
when { context.tls && context.method == "GET" };

@id("extra/992")
permit (principal in Substrate::Atespace::"team-a",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x992")
when { context.tls && context.method == "GET" };

@id("extra/993")
permit (principal in Substrate::Atespace::"team-x993",
        action == Substrate::Action::"HttpRequest",
        resource == Substrate::Endpoint::"host-x993")
when { context.tls && context.method == "GET" };

# Casefile: why an AI tool is down, and who has to fix it

When a remote AI tool stops answering, an agent sees one thing: an error. It retries, burns tokens, and
fails again. Casefile checks the tool from the outside, layer by layer, and answers the two questions
that matter: **why is it down, and who has to fix it.** It also tells the agent what to do next
(use it, wait, or switch) and can hand it a replacement that answers right now.

I pointed it at every remote tool the [Wellknown](https://wellknown.network) index lists as
unavailable. The result surprised me.

## At a glance

**Two out of three tools listed as unavailable are not down.**

| Of 15,561 tools checked | | |
|---|---|---|
| **10,214** | 66 in 100 | The server is up. A robots.txt rule covers the tool's address, so a careful health check stays out and the tool gets listed as down. |
| **4,763** | 31 in 100 | Really broken. Casefile names the cause and the owner for each one. |
| **584** | 4 in 100 | Answer an MCP hello right now. |

- Every one of the rules that closes them is written for all crawlers (`User-agent: *`). None is
  aimed at a health check: `Disallow: /` (3,454 tools), `Disallow: /api/` (3,161), `Disallow: /mcp`
  (2,256). If the owner wants the tool seen as working, the fix is one line, `Allow: /api/mcp`. Some
  owners may have closed it on purpose. Either way the tool is not down.
- They are not 10,214 separate decisions. One domain accounts for 1,812 of them (one subdomain per
  tool, the same rule on each), and the eight biggest domains for 2,978. The rest sit on about
  6,500 domains.
- This includes tools you know. The official Linear and Sentry MCP servers are both listed as
  unavailable, and both are fine.
- Of the really broken ones, 47 in 100 can only be fixed by the author (the listing points at an app
  that was deleted or an address that was never real), and 7 in 100 were temporary tunnels from
  someone's laptop that closed long ago.
- No language model decides anything. Code decides, and every claim carries the evidence it came from.

Live page, no login: https://casefile.larkwright.com

Video, 2 minutes: https://youtu.be/dFCoQozotvA

## How it uses the partner tech

| Partner | What Casefile does with it |
|---|---|
| **Wellknown** | The whole census is built on the index: the paged list API gave the 15,814 unavailable MCP addresses. `diagnose_listing` reads one listing and Wellknown's own last checks and says whether they agree with a fresh diagnosis. `find_working_replacement` asks Wellknown's search for live tools, then says hello to each one before recommending it. Wellknown's own check records are also my independent answer sheet (see the evaluation). |
| **BoxLite** | Not used. BoxLite's terms rule out probing systems you are not authorized to test, and a public checker is too close to that line, so the page, the JSON API and the MCP endpoint run on Larkwright's own server. Hosting only the fault lab there was planned and then left out. |
| **Sandcovery** | Not used, on purpose. Its terms do not allow probing other people's systems from its runtimes, and probing is what Casefile does. I would rather skip a prize than bend that. |

### What "unavailable" means in the index, and the terms

Wellknown's [status page](https://wellknown.network/docs/status) defines unavailable as two or more
failed checks in a row and no success in the last 7 days. Its checker obeys robots.txt, and in each
listing's own check history a check that robots.txt forbade is recorded as a failed one, with the
reason "disallowed by robots.txt" (150 of 150 in my sample). So the label is right by the index's
own rule, and Wellknown offers robots.txt as the way for a publisher to opt out. The trouble is what
an agent reads into the word: "unavailable" sounds like "down", and for two out of three it is not.
A separate label such as "closed to checks" would be true in both cases.

The index data is used under Wellknown's [terms](https://wellknown.network/terms): they allow
querying, caching and re-serving it with credit to Wellknown, and mirroring the list inside the
published limit of 30 requests a minute. The mirror made at most 26 a minute, the live lookups are
capped at 20, and only the fields the census needs were kept. Listings and status labels are Wellknown's;
the diagnosis is Casefile's.

## Try it (for judges)

1. Open the page. It starts on the census, so there is something to read before you click anything.
2. Click **Linear's tool, listed as unavailable**. That is a recorded case, so it opens at once.
   Then press **Check it** to run the same check live (about two seconds).
3. Type any tool address or Wellknown handle of your own.
4. Add it to an agent:

   ```
   claude mcp add --transport http casefile https://casefile.larkwright.com/mcp
   ```

   Then ask: *"The tool at https://expired.badssl.com/mcp keeps failing. Why, and what should I use instead?"*

MCP tools: `diagnose_tool`, `diagnose_listing`, `find_working_replacement`, `census_summary`.
All are read-only.

Run it yourself:

```
uv sync
uv run python -m casefile.server        # http://127.0.0.1:8080
uv run pytest                           # 302 offline tests
uv run python -m evals.run              # the replayable evaluation (needs internet)
```

## How it works

![Casefile architecture: an agent or a person asks the server, which reads the Wellknown index and checks the tool from the outside in](docs/architecture.svg)

Seven checks, in the order a request travels. The first one that fails is the cause, and the
checks after it are not blamed for it.

1. **Domain registration** (RDAP): is the name still registered, or on hold?
2. **DNS** (three public resolvers and DNSSEC; a command-line run can also ask the zone's own name servers)
3. **Routing** (is the address announced on the internet at all)
4. **Connection** (TCP on port 443)
5. **Certificate** (expired, wrong name, untrusted, or no site for this name)
6. **robots.txt**: read first, and obeyed. If it closes the tool's address, Casefile stops here.
7. **MCP hello**: one `initialize` request, the same first message any client sends. No tool is listed or called.

Then code maps what it saw to one of 41 named outcomes, each with an owner, fix steps, and advice
for a calling agent. It also knows the "nothing here" pages of 17 hosting platforms and the
address patterns of 45, 15 of them temporary tunnels and sandboxes. So "HTTP 404" becomes "the
Vercel deployment was deleted" or "this was an ngrok tunnel from someone's computer".

## Evaluation

Everything here can be re-run. The misses are named.

| Test | Result |
|---|---|
| **Known faults.** 22 public addresses broken in one known way (expired certificate, broken DNSSEC, unregistered domain, deleted app on six platforms, closed tunnels, and so on). The answer is written down in `evals/answer_key.json` before Casefile runs. | Exact cause named in **22 of 22**. On the first run it was 20 of 22: it missed the GitHub Pages and Netlify "no site here" pages. I added those two. A later replay got 21: the expired-certificate test host was slow, a follow-up probe timed out, and Casefile said "handshake fails" where it should have said "expired". Now the error the request itself hit wins over a probe that only timed out. |
| **Fault lab.** 20 more faults planted in Casefile's own server (`/lab/...`): hangs, crashes, a paywall, a moved tool, a tool closed by robots.txt. | 16 of them are checked offline in the unit tests. All 20 join the live replay with `python -m evals.run --lab <address>`. |
| **Healthy controls.** 16 well-known tools that work (GitHub, Notion, Stripe, Hugging Face and others). | **0 false alarms.** |
| **Baseline: a plain health check** on the same 22 faults (one request, 2xx means up). | Right about up or down in 21, right kind of cause in 16 to 18 depending on the run (it is one live request, so it wobbles), and it names no owner and no fix. It called a broken-DNSSEC domain healthy. |
| **Control from the index.** 936 tools Wellknown lists as live. | Casefile called 5 down (0.5%). Looking again: 1 really is gone, 1 lists a placeholder as its address, 3 were brief blips. I added one retry because of those 3. |
| **Second look.** Every one of the 4,763 broken tools, checked again 8 to 12 hours later, so that one bad minute is not counted as a failure. | **4,742 of 4,763** still broken, 4,684 for the same exact cause. 7 answered, 7 had closed themselves to checks, 7 could not be checked. |
| **Against the index's own records**, on random samples. | Closed by robots.txt: Wellknown's own last check says the same in **150 of 150**. Broken: the same kind of failure in 110 of 131, seen days apart. |

One command replays the first four rows: `uv run python -m evals.run`.

### The mistake that became evidence

My first robots.txt reader used Python's standard library. It takes the first rule that matches.
The standard (RFC 9309) says the longest rule wins. So for a file that says `Allow: /` and then
`Disallow: /mcp`, my reader went in where it should have stayed out.

I caught it because Wellknown's own records disagreed with mine on 39 of 43 sampled tools. I stopped
the run, wrote a reader that follows the standard (`casefile/robots.py`, 11 tests), threw the results
away and started over.

By then the wrong reader had already said hello to 773 tools that a correct reader keeps out.
742 of them answered. I am not proud of how I learned it, but it is the reason I can say these
tools are closed, not broken.

### One more thing the data shows

In a sample of 148 tools that answer right now, 32 are still recorded by the index as "disallowed by
robots.txt". In 21 of those, the owner already wrote an `Allow` line for the tool next to a broader
`Disallow`. Read by the standard, those files let a checker in. I cannot see the index's checker, so
I can only report the pattern. Another 41 answer with HTTP 402 (payment required before the hello),
which the index counts as a failed check.

## Cost and time

- **Money:** no model calls, no paid APIs. The only cost is one small box to host the page.
- **One check:** about 2 seconds (median 1.8 s, 9 in 10 under 3.6 s). A dead name is answered in 0.3 s.
- **The full census:** 15,814 addresses in about 30 minutes from one machine.
- **Load on other people's servers:** one robots.txt request per host, then one hello per tool
  address. If the hello is refused it tries the older transport once, and if the server stays silent
  it tries once more. One request at a time per host, and never more than 25 tool addresses on one host.

Who would use it: an agent that needs to stop retrying a dead tool; a tool author asking why their
tool is listed as unavailable; a registry that wants a cause and an owner next to each red label.

## Limits

- It sees a tool from the outside, from one place. A fault inside the tool, behind a working hello,
  is invisible to it.
- It never contacts an address that robots.txt closes. For those it can say the server is up, not
  that the tool works.
- Public addresses on ports 80 and 443 only. It does not log in anywhere.
- In the census, 64 checks (0.4%) followed a redirect to a different host and said hello there without
  first reading that host's robots.txt. The review below caught it. It is fixed, and I did not re-run
  those 64, so their results stand as first recorded.
- The totals are one run (Dec 11, 2026, 7:30 PM to midnight Eastern), all from one network. Every
  broken tool was looked at a second time 8 to 12 and a half hours later, from the same place. Tools come back
  and tools die.
- A name is called missing only on the word of three public resolvers (Cloudflare, Google, Quad9).
  They gave the same answer for 1,112 of the 1,113 DNS failures. No verdict rests on a domain's own
  name servers, and the second look did not ask them at all.
- 253 addresses were not checked (odd ports, or more than 25 tools on one host).
- 416 broken tools sit on names an outsider could register or claim, and so receive the calls agents
  still send. That is a real risk, so those are counted here and never listed. The raw run data is
  not in this repository for the same reason.

## Safety

Strangers type addresses into this, so every address goes through `casefile/guard.py`: public names
and public IP addresses only, ports 80 and 443 only, and every connection is pinned to an address
that was checked first, so a DNS answer cannot steer it into a private network. Redirects are
checked again at every hop.

The hosted checker also limits what is checked, not only who asks:

- A host gets one fresh check every ten minutes, whoever asks. In between, people get the stored
  result, and it says how old it is. A redirect cannot carry a check to a host that had its check in
  that time.
- The whole service makes at most 2,000 fresh checks a day, and one caller at most 200 of them. Past
  that it shows stored results only, and the page says so.
- One check follows redirects to three other hosts at most. Each of them counts as checked and gets
  its own log line.
- It has an end date. After it, stored results only.
- It checks https addresses only and never touches port 80. It stays out of the address ranges of the
  cloud it runs in, and because that cloud publishes no IPv6 ranges, it does not use IPv6 at all.
- The caller cannot shape what is sent and never gets the raw reply.
- The other-regions test ("deep") asks an outside probe network for one HEAD request from each of
  five regions. Where robots.txt let Casefile in, the probes ask for the tool's address. Where the
  server did not accept Casefile's connection at all, they ask for `/robots.txt`. Where robots.txt
  keeps Casefile out, they are not asked. A hosted copy can switch the test off
  (`CASEFILE_NO_DEEP`), and the one at casefile.larkwright.com does.
- Every request names itself: `Casefile/0.1.0` and the address of a page that says what it is. Two
  lines in robots.txt keep it out: `User-agent: Casefile` and `Disallow: /`.
- Every fresh check writes one log line: the time, the caller's address and the address checked. The
  page says so.

The hosted copy at casefile.larkwright.com runs on Larkwright's own server. Its checks leave from one
address, and other sites on that server share it. That is why the rules are this strict.

That server's front door adds rules of its own, which are not Casefile's:

- On the page, a tool address written as a bare IP number is refused by the front door before Casefile
  sees it. Names work. Through `/mcp` Casefile answers such an address itself.
- `/mcp` takes POST only.
- A caller gets 20 requests a second. Ten refused requests inside a minute block that caller's
  address for a day.

These are settings (`CASEFILE_HOST_GAP`, `CASEFILE_DAY_CHECKS`, `CASEFILE_CALLER_DAY`, `CASEFILE_UNTIL`,
`CASEFILE_HTTPS_ONLY`, `CASEFILE_DENY`, `CASEFILE_DENY_NETS`, `CASEFILE_NO_IPV6`, `CASEFILE_NO_DEEP`,
`CASEFILE_ABOUT`, `CASEFILE_CONTACT`; the list is at the top of `casefile/server.py`). The first two are on by default. The counters live in memory, so a restart
starts them again.

Before the page went public, a second reviewer that had not seen my reasoning read all the code and
attacked it. It confirmed the guard held, and it found real problems. Each one is fixed and has a
test (`tests/test_hardening.py`, `tests/test_server.py`):

| Found | Now |
|---|---|
| A 412-byte reply could freeze the whole server for ten seconds (a slow text pattern run on a compressed body). | The patterns are bounded and the body is capped. The same reply costs under a millisecond. |
| One caller could hold every slot by naming slow targets, and junk requests used up everyone's limit. | A caller is charged only for a valid address that is not in the cache, holds two running checks at most, and every check has a time budget. The MCP endpoint has the same per-caller limits. |
| IPv6 addresses that carry a private IPv4 address inside (NAT64 and similar) passed the guard. | Refused. |
| robots.txt was obeyed at the first address but not after a redirect to another host, and `/%6dcp` slipped past `Disallow: /mcp`. | The new host's robots.txt is read and obeyed, and paths are compared the way RFC 9309 says. |
| Words chosen by a checked server could reach an agent looking like Casefile's own. | They are cut to one short line, put inside quotes, and every result says they are data, not instructions. |
| The hosted checker would ask a domain's own name servers, so a caller could aim a DNS question at any address. | The hosted page asks three public resolvers only. |
| An odd reply or address could end in a bare server error. | Every failure is a plain message, never a stack trace. |

Then I asked the same reviewer to attack the fixes. Seven of the ten held as they were. It found
nine smaller gaps, and those are fixed and tested too:

- A robots.txt that redirects was followed to any page on any site. Now it is followed only to another
  robots.txt, or to a page on the same host.
- `/api%2Fmcp` and `/api\mcp` slipped past `Disallow: /api/`. A path is now read every way a server
  might read it, and one closed reading is enough to stay out.
- Invisible Unicode (tag characters, soft hyphens, variation selectors) passed the text cleaner, and a
  platform's error code and a redirect address reached the summary without quotes. All closed.
- Addresses in one IPv6 /64 counted as separate callers. They are one caller now.
- A check that ran out of time left its robots.txt request running. It is cancelled with the check.
- The same search asked six times at once sent every hello six times. Each candidate now gets one.
- A redirect could lead a check back into Casefile's own API, and `/lab/../api/...` passed as a lab
  address. Both refused.
- A TLS alert that the server names ("certificate expired") was read as a finding about its
  certificate. Now only Casefile's own verification of the certificate counts.
- 200 idle connections could make the server refuse new ones, and the container build fetched an
  unpinned build tool. The cap is higher, the lab's slow answers are capped, and the code is copied
  into the container instead of built.

A third pass checked those nine fixes. All nine held (one of them, idle connections, only partly:
see below), and it found four more things, fixed and tested the same way:

- If the server ran out of open files, a check could not open a socket and reported the tool as down
  with a DNS failure. That is my machine's trouble, not the tool's. Now such a check stops and says
  nothing was learned, the server asks for more open files at start, and it holds fewer connections
  than it has files.
- After the second round, a robots.txt that redirected to a page on another site counted as "no
  robots.txt", so the tool was contacted even if the real rules sat behind that redirect. Now the
  page is read when the other site's own robots.txt lets a robot fetch it, and its rules are obeyed.
  If the other site closes that page to robots, nobody can read rules there, so it counts as no
  robots.txt. If Casefile cannot tell, it stays out and says "not checked". 46 checks in the second
  look were made under the old reading. I ran those 46 again: 40 came out the same, 6 are now "not
  checked".
- A cancelled search could let two others send the same hello. They share it now.
- A redirect into Casefile's own address was reported as "closed by robots.txt". It now says what it
  is: a redirect that goes nowhere.

A fourth, short pass confirmed those four. It found one older mistake: a redirect such as
`Location: login.do` was read as a host called "login.do" instead of a page on the same server, so a
hello could go to a stranger, and `Location: mcp/` was called a dead redirect. Redirects are now read
the way a browser reads them, relative to the address that sent them. I ran the 114 census results
that involved a redirect again with the fix: none of them changed.

A fifth pass attacked the limits on what is checked, listed at the top of this section. The main rule
held: twenty callers at the same moment got one check between them. It found eight things. Seven are
fixed and tested, and one is in the open list below:

- With https-only set, the connection check still tried port 80. Not any more.
- One IP address written eight ways counted as eight hosts. An address is now kept in one spelling.
- A host that a redirect led to was contacted, but it was not logged and not counted, and one check
  could be sent on to 27 hosts. Now each such host has its own log line and counts for the day, and a
  check goes on to three other hosts at most.
- 2,000 questions about names that do not exist could use up the day for everyone. One caller now
  gets a share of the day.
- The stay-out list had no IPv6 blocks, because Oracle publishes none. While such a list is set,
  Casefile does not use IPv6.
- The log line was written only when the server was started one way. It is set up when the code loads.
- The page for server owners left out the connection and the certificate check that come before
  robots.txt, and the probes of the other-regions test. It lists them now.

One of the reviewer's own tests was stopped by this machine's safety check and was not retried. It
would have sent made-up hostile header and contact values to the new page. My own tests cover those
values, which is not the same as an independent check.

A sixth pass checked those fixes. Seven held, and the eighth is the open item below. It also found
one settings trap and five smaller gaps. All six are fixed and tested:

- Adding one IPv6 address by hand to the stay-out networks switched IPv6 back on for everything
  else. The test is now made list by list.
- A tool whose hello redirects to an address this copy leaves alone (plain http where only https is
  checked, IPv6, a stay-out network) was called down, and the agent was told to replace it. It now
  says "not checked". Such a host is not contacted, not logged and not counted.
- The other-regions test sent its probes to the tool's address even where robots.txt was never
  read, because the server refused the connection. There the probes now ask for `/robots.txt`.
- A redirect could carry a check up to three fresh checks past the day's limit or the caller's
  share. It stops there now.
- An address with a zone id (`[..%1]`, `[..%2]`) counted as a new host each time. Such addresses
  are refused.
- A name with only IPv6 addresses ended in "couldn't reach a clear verdict". It now says that it
  was not checked, and why.

A seventh, short pass read those six fixes. Nothing reached an address it should not. Five fixes
were right as they stood and two needed a follow-up, done and tested:

- "Not checked" had become too generous: a redirect to `http://localhost/` read as "this copy
  does not follow it" where the truth is "dead". The https-only rule is now judged last, after
  the address has passed every other test.
- A redirect to a host with one address on a stay-out network and one outside it could still end
  in a refusal of the whole check. The stay-out address is now left out wherever an address is
  picked.
- Older than these passes: a redirect to a name with no public address read as "moved". It is
  "dead" now, and such a host is not logged as checked.

An eighth look, at those follow-ups, found one more wrong "down": when the DNS answer about a
redirect's host was lost, the tool read as dead. A lost answer now reads as "not checked", and
"this host has no address" is believed only when three resolvers say so clearly.

The tests can no longer ask real DNS: a test that does fails.

Still open, on purpose:

- The ten-minute rule can be turned against a host, and not only once. Whoever asks about any
  address on a host takes that host's turn. For ten minutes everyone else gets the stored result for
  their own address, or is told to wait. A check that fails or runs out of time takes the turn too.
  One caller who asks about a made-up address on a host every ten minutes can hold that host all
  day: 144 turns, inside the share of 200. A redirect takes the turn of up to three hosts the asker
  never named. While a host is held, a tool whose robots.txt redirects there is "not checked", and
  the replacement search leaves out tools on it. I see no fix inside the rule; the alternative is to
  let many callers aim the checker at one host. A smaller share per caller (`CASEFILE_CALLER_DAY`)
  shortens it.
- A caller's share of the day is counted by address (for IPv6, by /64 block). Someone with ten IPv4
  addresses, or one home IPv6 line with its 256 blocks, can still use up the day. A check that ends
  early, at a name that does not exist, still counts.
- A refusal tells the asker that the host was contacted in the last ten minutes.

- The limits are per caller address. Behind a proxy that hides addresses every visitor is one caller,
  so the deployment has to say what its proxy sends (`CASEFILE_TRUST_PROXY`, `CASEFILE_CALLER_RUNNING`,
  `CASEFILE_CALLER_CHECKS`). Many addresses together can still fill the queue; the page then says "busy".
- The server should sit behind a proxy that limits and closes idle connections. On its own it does
  not: about a thousand idle connections from one place still make it answer "busy" to everyone, and
  where the system allows a process only 1,024 open files they can use those up. Checks then stop and
  say so; they do not guess.
- The ten-minute rule counts host names. Someone who owns many names can point them all at one
  server's address, and each name is a new host to Casefile. That server then sees one connection
  per name, which stops at the certificate check. The whole-server limits (60 checks a minute, 2,000
  a day) are what bound it.
- The page's styles are inline, so only its script is locked down by hash.
- When an address answers a hello with a 301 or 302, the hello is sent again to the new address,
  after that address's robots.txt allows it. Casefile wants to know if the new place answers.

## Built during the hackathon

All of it was built inside the Agent Stack 48 window (Dec 11 to 13, 2026): the checks, the cause
table, the robots.txt reader, the census, the page, the MCP server, the fault lab and the tests.
Listings and status labels are Wellknown's. The diagnosis is Casefile's own.

MIT licence.

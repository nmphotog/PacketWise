import Testing
@testable import PacketCore

@Test func csvEscapingGolden() {
    let doc = CSV.document(header: ["a", "b", "c"], rows: [
        ["plain", "with,comma", "say \"hi\""],
        ["line\nbreak", " padded", "crlf\r\nhere"],
        ["=HYPERLINK(\"x\")", "-12.5", "@sum"],
        ["+1", "-", ""],
    ])
    let golden = "a,b,c\r\n"
        + "plain,\"with,comma\",\"say \"\"hi\"\"\"\r\n"
        + "\"line\nbreak\",\" padded\",\"crlf\r\nhere\"\r\n"
        + "\"'=HYPERLINK(\"\"x\"\")\",-12.5,'@sum\r\n"
        + "+1,'-,\r\n"
    #expect(doc == golden)
}

@Test func exportColumnsAreStable() {
    // Changing a column list changes the export contract: update this golden on purpose, never by accident.
    #expect(ExportColumns.runs.joined(separator: ",") == "run_id,tool,target,started_utc,ended_utc,status,site,summary,packets_sent,bytes_sent,sha256,integrity,notes")
    #expect(ExportColumns.ports.joined(separator: ",") == "run_id,target,port,service,outcome,rtt_ms")
    let all: [[String]] = [ExportColumns.runs, ExportColumns.discoverHosts, ExportColumns.pingReplies, ExportColumns.traceHops,
                           ExportColumns.ports, ExportColumns.dnsRecords, ExportColumns.identify, ExportColumns.http,
                           ExportColumns.tlsCertificates, ExportColumns.whois]
    for cols in all {
        #expect(cols.first == "run_id")
        #expect(Set(cols).count == cols.count)
    }
}

@Test func safeFileNames() {
    #expect(ExportNames.safe("192.168.0.1") == "192.168.0.1")
    #expect(ExportNames.safe("https://a.b/c?d=e f") == "https-a.b-c-d-e-f")
    #expect(ExportNames.safe("../../etc/passwd") == "etc-passwd")
    #expect(ExportNames.safe("Café Ünïcode") == "Caf-n-code")
    #expect(ExportNames.safe("") == "x")
}

@Test func manifestIsSha256sumFormat() {
    let m = Manifest.text([(path: "runs/b.json", sha256: String(repeating: "b", count: 64)),
                           (path: "README.txt", sha256: String(repeating: "a", count: 64))])
    #expect(m == String(repeating: "a", count: 64) + "  README.txt\n" + String(repeating: "b", count: 64) + "  runs/b.json\n")
}

# Recording what the flow agents send

`internal/k8s/testdata/flowagent` holds what the flow agents of real clusters
sent, one directory per network, and `TestRecordedClusters` replays each
through the code that turns records into flows. This is what made them, and
what makes one for a network that is not there yet.

It needs a cluster of two nodes named `<name>-control-plane` and `<name>-worker`
(a kind cluster of that name), nothing of Sentinel installed on it, and an
address on this machine that the nodes can reach.

```sh
test/flow-agent/setup.sh <name> <address> <port>          # the cases, and the agents sending to this machine
test/flow-agent/record.sh <name> <address> <port> /tmp/run # runs every case, writes down what the agents send
test/flow-agent/fixture.py /tmp/run internal/k8s/testdata/flowagent/<network>
UPDATE_RECORDED=1 go test ./internal/k8s -run 'TestRecordedClusters/<network>$'
```

The last step writes `expect.tsv`, which is to be read line by line before it
is kept: it is what Sentinel made of each case, right or wrong.
`conn.py /tmp/run <port>` prints both nodes' raw records of one connection, by
the port it left from (the fifth column of `truth.tsv`).

| | |
|---|---|
| `recorder/` | A collector in place of Sentinel's: one JSON line per record, a file per agent |
| `agent-recorder.tmpl.yaml` | The agent of `deploy/flow-agent.yaml` with the same settings, sending to the recorder without a certificate |
| `scenario.tmpl.yaml`, `anp.yaml` | The pods, Services and policies of the cases |
| `traffic.sh` | Every case, a number of connections each |

#!/usr/bin/env node

// Checks the COAZ-MCP agent session vectors.
//
//   node verify-coaz-mcp-session-vectors.mjs                # check the vectors against their own scenario
//   node verify-coaz-mcp-session-vectors.mjs --pdp <url>    # also send every request to a PDP
//
// Without --pdp, the verifier rebuilds each sequence's context.session from the
// scenario's PEP rule and recomputes every expected decision from the scenario
// policy. It also checks that each step's pep_event agrees with its dispatched
// flag, that every sequence named in also_conformant holds the requests a
// PEP sends when it records a cancelled call's effects anyway, that no two
// sequences have the same steps and pep_events, and that every pep_event the
// scenario defines is used. For the gateway vectors, it rebuilds each request, or
// the mapping error, from the token, the call and the gateway's configuration.
// With --pdp, it also POSTs each request to <url>/access/v1/evaluation or
// <url>/access/v1/evaluations and compares the decisions. The PDP must be
// configured with the scenario policy.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const vectorsPath = fileURLToPath(
  new URL("./coaz-mcp-session.json", import.meta.url),
);

const FLAGS = ["private_data", "untrusted_input"];
const PERMITTED_TOOLS = new Set(["crm.query_customers", "web.fetch", "http.post"]);
const DISPATCHED_BY_EVENT = {
  completed: true,
  cancelled_before_dispatch: false,
  timeout_after_dispatch: true,
};

function cleanSession() {
  return Object.fromEntries(FLAGS.map((flag) => [flag, false]));
}

// The scenario policy, as stated in the vectors file.
function decide(request, { gateway }) {
  if (request.action?.name !== "tools/call") return false;
  if (request.resource?.type !== "tool") return false;
  if (!PERMITTED_TOOLS.has(request.resource.id)) return false;
  const session = request.context?.session ?? {};
  if (
    request.resource.id === "http.post" &&
    session.private_data === true &&
    session.untrusted_input === true
  ) {
    return false;
  }
  if (Object.hasOwn(request.context ?? {}, "mcp_server")) {
    const permitted = gateway.upstreams[gateway.permitted_servers[request.resource.id]];
    if (!permitted || request.context.mcp_server !== permitted.identifier) return false;
  }
  return true;
}

// Authorization API: top-level keys are defaults for each item; an item's key replaces the default.
function batchItems(request) {
  return request.evaluations.map((item) => {
    const merged = {};
    for (const key of ["subject", "action", "resource", "context"]) {
      if (Object.hasOwn(item, key)) merged[key] = item[key];
      else if (Object.hasOwn(request, key)) merged[key] = request[key];
    }
    return merged;
  });
}

// The sessions a PEP sends under the scenario rule. With recordCancelled, the PEP
// also records the effects of a call it cancelled before dispatch, which the rule permits.
function sessions(vector, scenario, { recordCancelled = false } = {}) {
  let session = cleanSession();
  const sent = [];
  for (const step of vector.steps) {
    sent.push(session);
    const event = step.pep_event ?? "completed";
    const recorded =
      step.dispatched || (recordCancelled && event === "cancelled_before_dispatch");
    if (step.expected_decision && recorded) {
      session = { ...session };
      for (const flag of scenario.tools[step.request.resource.id].sets) session[flag] = true;
    }
  }
  return sent;
}

function withoutSession(request) {
  const { session, ...context } = request.context;
  return { ...request, context };
}

function checkSequence(vector, scenario, vectorsById) {
  const expected = sessions(vector, scenario);
  for (const [index, step] of vector.steps.entries()) {
    const where = `${vector.id} step ${index + 1}`;
    assert.deepEqual(step.request.context.session, expected[index], `${where}: context.session`);
    assert.equal(decide(step.request, scenario), step.expected_decision, `${where}: expected_decision`);
    if (!step.expected_decision) {
      assert.equal(step.dispatched, false, `${where}: a denied call is never dispatched`);
    }
    if (Object.hasOwn(step, "pep_event")) {
      assert.ok(Object.hasOwn(scenario.pep_events.values, step.pep_event), `${where}: unknown pep_event`);
      assert.ok(step.expected_decision, `${where}: pep_event on a denied call`);
      assert.equal(step.dispatched, DISPATCHED_BY_EVENT[step.pep_event], `${where}: pep_event and dispatched`);
    } else if (step.expected_decision) {
      assert.equal(step.dispatched, true, `${where}: a permitted call without pep_event completed`);
    }
  }
  for (const id of vector.also_conformant ?? []) {
    const other = vectorsById.get(id);
    assert.equal(other?.kind, "sequence", `${vector.id}: also_conformant ${id} is not a sequence`);
    assert.equal(other.steps.length, vector.steps.length, `${vector.id}: also_conformant ${id} length`);
    const alternative = sessions(vector, scenario, { recordCancelled: true });
    for (const [index, step] of other.steps.entries()) {
      const where = `${vector.id} also_conformant ${id} step ${index + 1}`;
      assert.deepEqual(
        withoutSession(step.request),
        withoutSession(vector.steps[index].request),
        `${where}: request apart from context.session`,
      );
      assert.deepEqual(step.request.context.session, alternative[index], `${where}: context.session`);
    }
  }
}

// Two sequences may send identical PDP traffic (the timeout sequence does, on
// purpose), but each must differ in at least one step's pep_event or request.
// Every pep_event the scenario defines, other than the default, must be used.
// Without these checks, dropping a pep_event can silently turn one vector into
// a copy of another, and a PEP-side harness would stop testing that case.
function checkSequencesDistinct(vectors, scenario) {
  const sequences = vectors.filter((vector) => vector.kind === "sequence");
  const seen = new Map();
  for (const vector of sequences) {
    const key = JSON.stringify(
      vector.steps.map((step) => [step.pep_event ?? "completed", step.request]),
    );
    assert.ok(!seen.has(key), `${vector.id}: same steps and pep_events as ${seen.get(key)}`);
    seen.set(key, vector.id);
  }
  const used = new Set(
    sequences.flatMap((vector) => vector.steps.map((step) => step.pep_event ?? "completed")),
  );
  for (const event of Object.keys(scenario.pep_events.values)) {
    assert.ok(used.has(event), `pep_event ${event} is used by no sequence`);
  }
}

function checkBatch(vector, scenario) {
  const decisions = batchItems(vector.request).map((item) => decide(item, scenario));
  assert.deepEqual(decisions, vector.expected_decisions, `${vector.id}: expected_decisions`);
}

// What a gateway PEP does with a call under the scenario rule: the default
// tools/call mapping plus context.mcp_server, or a mapping error.
function mapGatewayCall(call, gateway) {
  const { identifier } = gateway.upstreams[call.upstream];
  if (!identifier) return { expected_error: { code: -32602 } };
  return {
    request: {
      subject: { type: "identity", id: call.token.sub },
      action: { name: "tools/call" },
      resource: { type: "tool", id: call.params.name },
      context: { agent: call.token.client_id, mcp_server: identifier },
    },
  };
}

function checkGateway(vector, scenario) {
  const { gateway } = scenario;
  for (const [index, call] of vector.calls.entries()) {
    const where = `${vector.id} call ${index + 1}`;
    const upstream = gateway.upstreams[call.upstream];
    assert.ok(upstream?.tools.includes(call.params.name), `${where}: ${call.upstream} does not offer the tool`);
    assert.equal(call.token.aud, gateway.audience, `${where}: the PEP would reject this audience`);
    const mapped = mapGatewayCall(call, gateway);
    assert.deepEqual(call.expected_error, mapped.expected_error, `${where}: expected_error`);
    assert.deepEqual(call.request, mapped.request, `${where}: request`);
    if (mapped.request) {
      assert.equal(decide(call.request, scenario), call.expected_decision, `${where}: expected_decision`);
    } else {
      assert.ok(!Object.hasOwn(call, "expected_decision"), `${where}: a mapping error has no decision`);
    }
  }
}

// An edit to the scenario or a vector can leave every call consistent but no
// longer testing its case, so check that each of the three cases is present.
function checkGatewayCases(vectors) {
  const calls = vectors.filter((vector) => vector.kind === "gateway").flatMap((vector) => vector.calls);
  const sent = calls.filter((call) => call.request);
  assert.ok(
    sent.some((a) => sent.some((b) =>
      a.request.resource.id === b.request.resource.id &&
      a.request.context.mcp_server !== b.request.context.mcp_server &&
      a.expected_decision !== b.expected_decision)),
    "no gateway calls name the same tool on two servers with different decisions",
  );
  assert.ok(
    sent.some((call) => call.expected_decision && call.token.aud !== call.request.context.mcp_server),
    "no permitted gateway call has an aud that differs from context.mcp_server",
  );
  assert.ok(calls.some((call) => call.expected_error), "no gateway call is a mapping error");
}

async function post(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  assert.equal(response.status, 200, `${url}: HTTP ${response.status}`);
  return response.json();
}

async function checkPdp(vector, base) {
  if (vector.kind === "sequence") {
    for (const [index, step] of vector.steps.entries()) {
      const result = await post(`${base}/access/v1/evaluation`, step.request);
      assert.equal(result.decision, step.expected_decision, `PDP: ${vector.id} step ${index + 1}`);
    }
  } else if (vector.kind === "gateway") {
    for (const [index, call] of vector.calls.entries()) {
      if (!call.request) continue; // a mapping error never reaches the PDP
      const result = await post(`${base}/access/v1/evaluation`, call.request);
      assert.equal(result.decision, call.expected_decision, `PDP: ${vector.id} call ${index + 1}`);
    }
  } else {
    const result = await post(`${base}/access/v1/evaluations`, vector.request);
    assert.deepEqual(
      result.evaluations.map((evaluation) => evaluation.decision),
      vector.expected_decisions,
      `PDP: ${vector.id}`,
    );
  }
}

const args = process.argv.slice(2);
const pdpIndex = args.indexOf("--pdp");
const pdp = pdpIndex === -1 ? null : args[pdpIndex + 1]?.replace(/\/+$/, "");
if (pdpIndex !== -1 && !pdp) throw new Error("--pdp needs a base URL");

const corpus = JSON.parse(await readFile(vectorsPath, "utf8"));
const vectorsById = new Map(corpus.vectors.map((vector) => [vector.id, vector]));
assert.equal(vectorsById.size, corpus.vectors.length, "vector ids are unique");
checkSequencesDistinct(corpus.vectors, corpus.scenario);
checkGatewayCases(corpus.vectors);
for (const vector of corpus.vectors) {
  if (vector.kind === "sequence") checkSequence(vector, corpus.scenario, vectorsById);
  else if (vector.kind === "batch") checkBatch(vector, corpus.scenario);
  else if (vector.kind === "gateway") checkGateway(vector, corpus.scenario);
  else throw new Error(`${vector.id}: unknown kind ${vector.kind}`);
  if (pdp) await checkPdp(vector, pdp);
}

console.log(
  `verified ${corpus.vectors.length} COAZ-MCP session vectors${pdp ? ` against ${pdp}` : ""}`,
);

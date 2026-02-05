# GraphQL DoS Payload Generator (Burp Suite Extension)

A Burp Suite context-menu extension for generating GraphQL attack payloads directly from existing GraphQL HTTP requests.

The extension focuses on common GraphQL DoS amplification techniques (alias batching and array batching) and quick schema reconnaissance via introspection.  
All actions rewrite the currently selected request in-place.

---

## Features

### Alias-based Batching

Creates a single GraphQL operation with many aliased copies of the same selection set.

Example (conceptual):

query {
  alias0: <selection>
  alias1: <selection>
  alias2: <selection>
}

Behavior:
- extracts the inner selection block,
- detects operation type (query, mutation, subscription),
- inlines variables into the query (best-effort),
- generates multiple aliased fields,
- updates Content-Length.

The number of aliases is configurable via prompt (default: 10).

---

### Array-based Batching

Generates a JSON array containing multiple identical GraphQL operations.

Conceptual example:

[
  { "operationName": null, "variables": {}, "query": "..." },
  { "operationName": null, "variables": {}, "query": "..." }
]

Used to test GraphQL servers that support batch requests.

The number of array items is configurable via prompt (default: 10).

---

### Introspection Query

Replaces the request body with a full GraphQL introspection query using __schema.

Behavior:
- sets operationName to null,
- clears variables,
- rewrites request body,
- updates Content-Length.

Useful for quickly checking whether introspection is enabled.

---

## Burp Integration

The extension adds a top-level context menu:

GraphQL Attacks
- Generate Alias-based Batching
- Generate Array-based Batching
- Run Introspection Query

The menu appears when right-clicking a request in:
- Repeater
- Proxy History
- Target → Site Map

---

## Input Requirements

The selected request must contain a JSON GraphQL body with at least:

{
  "query": "..."
}

Optional fields:
- variables
- operationName

If the request body is not valid JSON or does not contain query, the extension does nothing.

---

## Variable Inlining (Alias Batching)

During alias batching, GraphQL variables are replaced inline as follows:

- Boolean → true / false
- Number → numeric value
- Other types → JSON-encoded value

This is a best-effort transformation.

---

## Notes

- The extension modifies the selected request directly — duplicate the request before use if needed.
- Alias batching may significantly increase execution cost on the backend.
- Array batching depends on server-side support for batched GraphQL requests.
- Introspection queries may be blocked or rate-limited on hardened endpoints.

---

## Installation

1. Burp Suite → Extender → Extensions → Add
2. Type: Python
3. Select the extension .py file
4. Configure Jython 2.7 in Extender → Options → Python Environment
5. Load the extension

On successful load, Burp output shows:

GraphQL - by Pawel Zdunek (AFINE)

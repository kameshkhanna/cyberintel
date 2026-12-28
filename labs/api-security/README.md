# CyberIntel API Security Lab

## Project 01: Broken Object Level Authorisation (BOLA)

**Classification:** OWASP API1:2023
**Environment:** Localhost-only Python API
**Status:** Controlled lab demonstration

## Objective

Demonstrate how missing object-level authorisation allows one
synthetic user to retrieve another user's private order record.

## Test environment

- Python standard-library HTTP server
- Synthetic identities: alice and bob
- Synthetic orders: 1001 and 1002
- Local endpoint: GET /api/orders/{id}
- Identity simulation: X-Lab-User HTTP header

The identity header is not real authentication.

## Vulnerability

The deliberately vulnerable mode retrieves an order using its ID
without validating whether the requesting user owns that order.

### Reproduction

Start the local server:

    LAB_MODE=vulnerable python3 labs/api-security/app.py

Send the request:

    curl -i -H "X-Lab-User: alice" \
      http://127.0.0.1:8008/api/orders/1002

Observed response:

    HTTP/1.0 200 OK

    {"id":"1002","owner":"bob","item":"Monitor"}

Alice can retrieve an order belonging to Bob.

## Remediation

Secure mode checks object ownership before returning the record.

Start the server:

    LAB_MODE=secure python3 labs/api-security/app.py

Repeat the same request.

Observed response:

    HTTP/1.0 403 Forbidden

    {"error":"Access denied"}

## Root cause

Missing server-side object-level authorisation.

## Security impact

In a real application, such a weakness could expose records
belonging to other users. The impact depends on the affected
data, permissions and business processes.

## Limitations

This is an educational simulation, not a production security assessment.

- Authentication is simulated.
- All records are synthetic.
- The vulnerable server binds to 127.0.0.1.
- No external systems were assessed.

## Next steps

- Extend automated security tests.
- Add a secure authentication demonstration.
- Add a reproducible container-based environment.
- Publish a sanitised case study on CyberIntel.

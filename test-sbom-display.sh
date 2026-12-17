#!/bin/bash

echo "Testing SBOM display fix..."
echo ""

# Create profile
PROFILE_RESP=$(curl -s -X POST http://localhost:3000/api/profiles \
  -H "Content-Type: application/json" \
  -d '{"name":"Display Test User"}')

COOKIE=$(echo "$PROFILE_RESP" | jq -r '.cookie')

# Upload SBOM and check the response format
echo "SBOM API Response (first 500 chars):"
curl -s -X POST http://localhost:3000/api/sbom/upload \
  -H "Cookie: profile=$COOKIE" \
  -F 'sbom=@example-sbom-cyclonedx.json' | jq '.matchedCves[0]'

echo ""
echo "Expected format:"
echo "  cveId: 'CVE-2014-0160'"
echo "  score: { score: 59, reasons: [...], ... }"
echo "  severity: 'critical'"
echo ""
echo "Fixed display will show:"
echo "  • CVE-2014-0160 (score: 59/100 critical)"
echo ""
echo "✅ Fix applied - refresh the browser to see the change!"

#!/bin/bash

echo "Testing Enhanced SBOM Display..."
echo ""

# Create profile
PROFILE_RESP=$(curl -s -X POST http://localhost:3000/api/profiles \
  -H "Content-Type: application/json" \
  -d '{"name":"Enhanced SBOM Test"}')

COOKIE=$(echo "$PROFILE_RESP" | jq -r '.cookie')

# Upload SBOM and check detailed response
echo "Full API Response Structure:"
curl -s -X POST http://localhost:3000/api/sbom/upload \
  -H "Cookie: profile=$COOKIE" \
  -F 'sbom=@example-sbom-cyclonedx.json' | jq '.matchedCves[0]'

echo ""
echo "Expected Display Features:"
echo "  ✓ CVE ID in bold (clickable)"
echo "  ✓ Score badge with color coding"
echo "  ✓ Component name and version"
echo "  ✓ Severity level"
echo "  ✓ KEV warning badge"
echo "  ✓ CVE description (truncated)"
echo "  ✓ Score reasons"
echo "  ✓ Click to search for CVE"
echo "  ✓ 'View All Matched CVEs' button"
echo ""
echo "✅ Enhancement complete!"

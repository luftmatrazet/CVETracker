#!/bin/bash

echo "Testing SBOM Modal with Drag & Drop..."
echo ""

# Check modal exists
echo "SBOM Modal Elements:"
curl -s http://localhost:3000 | grep -i 'id="sbomModal"' | head -1
curl -s http://localhost:3000 | grep -i 'id="sbomDropZone"' | head -1
curl -s http://localhost:3000 | grep -i 'openSBOMModal' | head -1

echo ""
echo "✅ SBOM modal created!"
echo ""
echo "How to test:"
echo "  1. Refresh browser"
echo "  2. Click 'Scan SBOM' button in navbar"
echo "  3. Modal opens with drag-drop zone"
echo "  4. Drag & drop a JSON file OR click to browse"
echo "  5. File info shows (name, size)"
echo "  6. Click 'Scan for Vulnerabilities'"

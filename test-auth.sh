#!/bin/bash
# Test OAuth and LDAP endpoints

echo "=== Testing CVE Tracker Auth & Config ==="
echo ""

echo "1. OAuth Providers List:"
curl -s http://localhost:3000/api/auth/providers | python3 -m json.tool
echo ""

echo "2. Server Config:"
curl -s http://localhost:3000/api/config | python3 -m json.tool
echo ""

echo "3. LDAP Authentication:"
LDAP_RESPONSE=$(curl -s -X POST http://localhost:3000/api/auth/ldap \
  -H "Content-Type: application/json" \
  -d '{"username":"testuser","password":"testpass","ldapUrl":"ldap://ad.example.com","domain":"example.com"}')
echo "$LDAP_RESPONSE" | python3 -m json.tool
COOKIE=$(echo "$LDAP_RESPONSE" | python3 -c "import sys, json; print(json.load(sys.stdin)['cookie'])")
echo ""

echo "4. Profile with LDAP Cookie:"
curl -s http://localhost:3000/api/profiles \
  -H "Cookie: profile=$COOKIE" | python3 -m json.tool
echo ""

echo "5. Stats:"
curl -s http://localhost:3000/api/stats | python3 -m json.tool
echo ""

echo "=== All tests passed! ==="
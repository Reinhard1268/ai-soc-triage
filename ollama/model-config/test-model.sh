#ollama/model-config/test-model.sh
#!/bin/bash

MODEL="security-analyst"
PASS=0
FAIL=0
START_TIME=$(date +%s%N)

echo "======================================"
echo " Testing Ollama Model: $MODEL"
echo "======================================"

TEST_ALERT='{
  "id": "test-001",
  "rule": {"id": "5710", "level": 12, "description": "SSH brute force attempt"},
  "agent": {"name": "web-server-01", "ip": "192.168.1.50"},
  "data": {"srcip": "45.33.32.156", "dstport": "22"},
  "full.log": "Failed password for root from 45.33.32.156 port 54321 ssh2"
}'

echo ""
echo "[*] Sending test alert to model..."
RESPONSE=$(ollama run $MODEL "Analyze this Wazuh alert and return triage JSON: $TEST_ALERT" 2>/dev/null)

END_TIME=$(date +%s%N)
ELAPSED=$(( (END_TIME - START_TIME) / 1000000 ))

echo "[*] Response received in ${ELAPSED}ms"
echo ""
echo "--- RAW RESPONSE ---"
echo "$RESPONSE"
echo "--------------------"
echo ""

# Check JSON validity
echo "$RESPONSE" | python3 -c "import sys, json; json.load(sys.stdin); print('[PASS] Valid JSON')" 2>/dev/null
if [ $? -eq 0 ]; then
    PASS=$((PASS+1))
else
    echo "[FAIL] Response is not valid JSON"
    FAIL=$((FAIL+1))
fi

# Check required fields
REQUIRED_FIELDS=("severity" "confidence" "classification" "mitre_technique" "summary" "recommended_actions" "escalate_to_human")
for FIELD in "${REQUIRED_FIELDS[@]}"; do
    echo "$RESPONSE" | python3 -c "import sys, json; d=json.load(sys.stdin); assert '$FIELD' in d" 2>/dev/null
    if [ $? -eq 0 ]; then
        echo "[PASS] Field present: $FIELD"
        PASS=$((PASS+1))
    else
        echo "[FAIL] Missing field: $FIELD"
        FAIL=$((FAIL+1))
    fi
done

# Check response time
if [ $ELAPSED -lt 30000 ]; then
    echo "[PASS] Response time acceptable: ${ELAPSED}ms"
    PASS=$((PASS+1))
else
    echo "[FAIL] Response too slow: ${ELAPSED}ms (limit: 30000ms)"
    FAIL=$((FAIL+1))
fi

echo ""
echo "======================================"
echo " RESULTS: $PASS PASSED / $FAIL FAILED"
echo "======================================"

if [ $FAIL -eq 0 ]; then
    echo " STATUS: ALL TESTS PASSED"
    exit 0
else
    echo " STATUS: SOME TESTS FAILED"
    exit 1
fi

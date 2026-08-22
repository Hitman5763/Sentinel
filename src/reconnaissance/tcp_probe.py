

from fingerprint import (
    
    analyze_host
)





result = analyze_host("192.168.56.101", 8000)

print(result["host"])
print(result["fingerprint"])
print(result["os"])
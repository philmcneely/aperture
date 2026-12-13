// policy-keygen generates the ML-DSA-65 policy-signing keypair.
// The private seed goes ONLY to a vault / CI secret
// (APERTURE_POLICY_SIGNING_SEED); the public key is committed at
// contract/policy-signing.pub and embedded in the sensor binary.
//
// Usage: go run ./cmd/policy-keygen
package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"github.com/aperture-security/aperture/sensor/crypto"
)

func main() {
	kp, err := crypto.GenerateSignKey(crypto.MLDSA65)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("# ML-DSA-65 policy-signing keypair (FIPS 204).")
	fmt.Println("# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.")
	fmt.Printf("APERTURE_POLICY_SIGNING_PUBLIC=%s\n", base64.StdEncoding.EncodeToString(kp.PublicBytes()))
	fmt.Printf("APERTURE_POLICY_SIGNING_SEED=%s\n", base64.StdEncoding.EncodeToString(kp.PrivateSeed()))
}

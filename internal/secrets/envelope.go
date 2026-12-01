package secrets

import (
	"context"
	"fmt"
)

// Seal encrypts plaintext for another part of veho (the Web UI's sessions
// and its cookie key) as a secret is sealed: under a new DEK, wrapped by KEK
// version kekVersion, both bound to label and id, so that a blob moved to
// another row or use does not decrypt.
func Seal(ctx context.Context, kek KEK, kekVersion int, label string, id, plaintext []byte) (wrappedDEK, ciphertext []byte, err error) {
	dek := newKey()
	defer clear(dek)
	if ciphertext, err = seal(dek, plaintext, aad(label, id)); err != nil {
		return nil, nil, err
	}
	if wrappedDEK, err = kek.WrapDEK(ctx, kekVersion, aad(label+"/dek", id, u32(kekVersion)), dek); err != nil {
		return nil, nil, err
	}
	return wrappedDEK, ciphertext, nil
}

// Open is the reverse of Seal.
func Open(ctx context.Context, kek KEK, kekVersion int, label string, id, wrappedDEK, ciphertext []byte) ([]byte, error) {
	dek, err := kek.UnwrapDEK(ctx, kekVersion, aad(label+"/dek", id, u32(kekVersion)), wrappedDEK)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	out, err := open(dek, ciphertext, aad(label, id))
	if err != nil {
		return nil, fmt.Errorf("secrets: %s: %w", label, err)
	}
	return out, nil
}

// ActiveKEK returns the version of the active KEK.
func ActiveKEK(ctx context.Context, q Querier) (int, error) {
	rows, err := q.Query(ctx, "select version from veho.kek where state = 'active'")
	if err != nil {
		return 0, fmt.Errorf("secrets: the active KEK: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return 0, fmt.Errorf("secrets: no active KEK: %w", rows.Err())
	}
	var v int
	if err := rows.Scan(&v); err != nil {
		return 0, fmt.Errorf("secrets: the active KEK: %w", err)
	}
	return v, nil
}

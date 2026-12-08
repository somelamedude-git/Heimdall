package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"error"
)

func encryptGCM(data []byte, key []byte) ([]byte, error){
	block, err := aes.NewCipher(key)
	
	if err != nil{
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)

	if err != nil{
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil{
		return nil, err
	}

	return gcm.Seal(nonce, nonce, data, nil), nil
}

func decryptGCM(cipherText []byte, key []byte) ([]byte, error){
	block, err := aes.NewCipher(key)

	if err != nil{
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)

	if err != nil{
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize{
		return nil, fmt.Errorf("Ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}
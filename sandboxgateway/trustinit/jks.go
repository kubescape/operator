package trustinit

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	jksMagic   = 0xFEEDFEED
	jceksMagic = 0xCECECECE
)

func isJKS(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	m := binary.BigEndian.Uint32(data)
	return m == jksMagic || m == jceksMagic
}

// decodeJKS returns the trusted certificates of a JKS or JCEKS store, and the first
// certificate of each key entry, which Java also trusts. The integrity hash is not
// checked: only public certificates are read.
func decodeJKS(data []byte) ([]*x509.Certificate, error) {
	r := bytes.NewReader(data)
	var head struct{ Magic, Version, Count uint32 }
	if err := binary.Read(r, binary.BigEndian, &head); err != nil {
		return nil, fmt.Errorf("jks header: %w", err)
	}
	if head.Version != 1 && head.Version != 2 {
		return nil, fmt.Errorf("jks version %d not supported", head.Version)
	}
	var certs []*x509.Certificate
	for i := uint32(0); i < head.Count; i++ {
		var tag uint32
		if err := binary.Read(r, binary.BigEndian, &tag); err != nil {
			return nil, err
		}
		if _, err := readUTF(r); err != nil { // alias
			return nil, err
		}
		if _, err := r.Seek(8, io.SeekCurrent); err != nil { // timestamp
			return nil, err
		}
		switch tag {
		case 1: // private key and its chain
			if _, err := readBlock(r); err != nil {
				return nil, err
			}
			var n uint32
			if err := binary.Read(r, binary.BigEndian, &n); err != nil {
				return nil, err
			}
			for j := uint32(0); j < n; j++ {
				cert, err := readCert(r, head.Version)
				if err != nil {
					return nil, err
				}
				if j == 0 && cert != nil {
					certs = append(certs, cert)
				}
			}
		case 2: // trusted certificate
			cert, err := readCert(r, head.Version)
			if err != nil {
				return nil, err
			}
			if cert != nil {
				certs = append(certs, cert)
			}
		default:
			// A JCEKS secret key is a serialized Java object of unknown length.
			return nil, fmt.Errorf("jks entry type %d not supported", tag)
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate in the store")
	}
	return certs, nil
}

func readUTF(r *bytes.Reader) (string, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return "", err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func readBlock(r *bytes.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if int64(n) > int64(r.Len()) {
		return nil, errors.New("jks entry longer than the store")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// readCert returns nil for a certificate type other than X.509.
func readCert(r *bytes.Reader, version uint32) (*x509.Certificate, error) {
	kind := "X.509"
	if version == 2 {
		var err error
		if kind, err = readUTF(r); err != nil {
			return nil, err
		}
	}
	der, err := readBlock(r)
	if err != nil {
		return nil, err
	}
	if kind != "X.509" {
		return nil, nil
	}
	return x509.ParseCertificate(der)
}

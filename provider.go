package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/transip"
)

const (
	providerType = "transip-dns"
	accessType   = "transip-dns"
)

type accessConfig struct {
	AccountName    setting `json:"accountName"`
	PrivateKeyPath setting `json:"privateKeyPath"`
}

func (c accessConfig) validate() error {
	if c.AccountName == "" {
		return fmt.Errorf("DNS access config requires %s", "accountName")
	}
	if c.PrivateKeyPath == "" {
		return fmt.Errorf("DNS access config requires %s", "privateKeyPath")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"TRANSIP_ACCOUNT_NAME":     string(access.AccountName),
		"TRANSIP_PRIVATE_KEY_PATH": string(access.PrivateKeyPath),
		"TRANSIP_HTTP_TIMEOUT":     string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["TRANSIP_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}

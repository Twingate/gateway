// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	"github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/google/uuid"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"gateway/internal/config"
)

const (
	// Issuance runs inside a TLS handshake, so poll quickly and give up well before a client would.
	awsIssueMinDelay = 100 * time.Millisecond
	awsIssueMaxDelay = 1 * time.Second
	awsIssueMaxWait  = 15 * time.Second
	// The handshake's context is never canceled and the SDK's HTTP client has no response timeout,
	// so a stalled IssueCertificate call needs its own deadline.
	awsIssueCallTimeout = 10 * time.Second
	// run's context is the process's setup context, which has no deadline.
	awsRunTimeout = 30 * time.Second
)

var (
	errAWSCANotActive    = errors.New("AWS Private CA certificate authority is not active")
	errAWSCANoAlgorithm  = errors.New("AWS Private CA certificate authority has no signing algorithm")
	errAWSIssuerNotReady = errors.New("AWS Private CA issuer is not running")
)

// acmPCAClient is the subset of the AWS Private CA API the issuer uses.
type acmPCAClient interface {
	acmpca.GetCertificateAPIClient
	IssueCertificate(
		ctx context.Context,
		params *acmpca.IssueCertificateInput,
		optFns ...func(*acmpca.Options),
	) (*acmpca.IssueCertificateOutput, error)
	DescribeCertificateAuthority(
		ctx context.Context,
		params *acmpca.DescribeCertificateAuthorityInput,
		optFns ...func(*acmpca.Options),
	) (*acmpca.DescribeCertificateAuthorityOutput, error)
}

// awsPrivateIssuer issues leaf certificates through AWS Private CA.
type awsPrivateIssuer struct {
	caARN         string
	templateARN   string
	assumeRoleARN string
	region        string

	signingAlgorithm types.SigningAlgorithm

	client acmPCAClient
}

func newAWSPrivateIssuer(cfg *config.TLSAWSPrivateCAIssuerConfig) *awsPrivateIssuer {
	// The ARN is validated when the config loads.
	parsed, _ := arn.Parse(cfg.CertificateAuthorityARN)

	return &awsPrivateIssuer{
		caARN:            cfg.CertificateAuthorityARN,
		templateARN:      cfg.TemplateARN,
		assumeRoleARN:    cfg.AssumeRoleARN,
		region:           parsed.Region,
		signingAlgorithm: types.SigningAlgorithm(cfg.SigningAlgorithm),
	}
}

// run creates the AWS Private CA client and checks the certificate authority can issue, so a wrong
// ARN, missing permission or disabled authority fails at startup instead of on the first handshake.
func (a *awsPrivateIssuer) run(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, awsRunTimeout)
	defer cancel()

	if a.client == nil {
		awsConfig, err := a.loadAWSConfig(ctx)
		if err != nil {
			return err
		}

		a.client = acmpca.NewFromConfig(awsConfig)
	}

	described, err := a.client.DescribeCertificateAuthority(ctx, &acmpca.DescribeCertificateAuthorityInput{
		CertificateAuthorityArn: aws.String(a.caARN),
	})
	if err != nil {
		return fmt.Errorf("failed to describe AWS Private CA certificate authority: %w", err)
	}

	ca := described.CertificateAuthority
	if ca == nil || ca.Status != types.CertificateAuthorityStatusActive {
		return fmt.Errorf("%w: %q", errAWSCANotActive, a.caARN)
	}

	if a.signingAlgorithm == "" {
		if ca.CertificateAuthorityConfiguration == nil || ca.CertificateAuthorityConfiguration.SigningAlgorithm == "" {
			return fmt.Errorf("%w: %q", errAWSCANoAlgorithm, a.caARN)
		}

		a.signingAlgorithm = ca.CertificateAuthorityConfiguration.SigningAlgorithm
	}

	return nil
}

// loadAWSConfig loads the default AWS configuration for the certificate authority's region, assuming
// the configured role when there is one.
func (a *awsPrivateIssuer) loadAWSConfig(ctx context.Context) (aws.Config, error) {
	awsConfig, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(a.region))
	if err != nil {
		return aws.Config{}, fmt.Errorf("failed to load AWS config: %w", err)
	}

	if a.assumeRoleARN != "" {
		awsConfig.Credentials = aws.NewCredentialsCache(
			stscreds.NewAssumeRoleProvider(sts.NewFromConfig(awsConfig), a.assumeRoleARN),
		)
	}

	return awsConfig, nil
}

// sign has the certificate authority sign the request. AWS issues asynchronously, so it waits for
// the certificate to be ready. If the context is canceled, the request is aborted.
func (a *awsPrivateIssuer) sign(
	ctx context.Context,
	req *certificateRequest,
) (*x509.Certificate, []*x509.Certificate, error) {
	if a.client == nil || a.signingAlgorithm == "" {
		return nil, nil, errAWSIssuerNotReady
	}

	csr, err := req.csr()
	if err != nil {
		return nil, nil, err
	}

	input := &acmpca.IssueCertificateInput{
		CertificateAuthorityArn: aws.String(a.caARN),
		Csr:                     pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificateRequest, Bytes: csr}),
		SigningAlgorithm:        a.signingAlgorithm,
		// Absolute validity has second precision, which verifyIssuedCertificate's TTL check needs.
		Validity: &types.Validity{
			Type:  types.ValidityPeriodTypeAbsolute,
			Value: aws.Int64(time.Now().Add(req.ttl).Unix()),
		},
		IdempotencyToken: aws.String(uuid.NewString()),
		// Saves a GetCertificate round trip where the region supports it, see
		// https://docs.aws.amazon.com/privateca/latest/userguide/troubleshoot-certificate-mode-no-certificate.html
		ReturnValues: types.IssueCertificateReturnValueCertificate,
	}

	if a.templateARN != "" {
		input.TemplateArn = aws.String(a.templateARN)
	}

	issueCtx, cancel := context.WithTimeout(ctx, awsIssueCallTimeout)
	defer cancel()

	issued, err := a.client.IssueCertificate(issueCtx, input)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to issue certificate: %w", err)
	}

	certificatePEM, chainPEM := aws.ToString(issued.Certificate), aws.ToString(issued.CertificateChain)

	// Some regions do not return the certificate yet, so fall back to fetching it once issued.
	if certificatePEM == "" {
		fetched, err := a.waitForCertificate(ctx, issued.CertificateArn)
		if err != nil {
			return nil, nil, err
		}

		certificatePEM, chainPEM = aws.ToString(fetched.Certificate), aws.ToString(fetched.CertificateChain)
	}

	chain, err := parseCertificateChain([]string{certificatePEM, chainPEM})
	if err != nil {
		return nil, nil, err
	}

	leaf := chain[0]
	if err := verifyIssuedCertificate(leaf, req); err != nil {
		return nil, nil, err
	}

	return leaf, chain[1:], nil
}

// waitForCertificate polls until AWS has issued the certificate, then returns it.
func (a *awsPrivateIssuer) waitForCertificate(
	ctx context.Context,
	certificateARN *string,
) (*acmpca.GetCertificateOutput, error) {
	waiter := acmpca.NewCertificateIssuedWaiter(a.client, func(o *acmpca.CertificateIssuedWaiterOptions) {
		o.MinDelay = awsIssueMinDelay
		o.MaxDelay = awsIssueMaxDelay
		o.Retryable = retryWhileIssuing
	})

	fetched, err := waiter.WaitForOutput(ctx, &acmpca.GetCertificateInput{
		CertificateAuthorityArn: aws.String(a.caARN),
		CertificateArn:          certificateARN,
	}, awsIssueMaxWait)
	if err != nil {
		return nil, fmt.Errorf("failed waiting for certificate to be issued: %w", err)
	}

	return fetched, nil
}

// retryWhileIssuing retries only while AWS is still issuing the certificate. The SDK's default
// replaces an AccessDeniedException with a bare "waiter state transitioned to Failure", which hides
// the missing permission from the operator.
func retryWhileIssuing(
	_ context.Context,
	_ *acmpca.GetCertificateInput,
	_ *acmpca.GetCertificateOutput,
	err error,
) (bool, error) {
	if err == nil {
		return false, nil
	}

	if _, ok := errors.AsType[*types.RequestInProgressException](err); ok {
		return true, nil
	}

	return false, err
}

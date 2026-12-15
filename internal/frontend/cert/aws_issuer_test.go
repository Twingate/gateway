// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	"github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/config"
)

const (
	testAWSCAARN          = "arn:aws:acm-pca:eu-west-2:123456789012:certificate-authority/11111111-2222-3333-4444-555555555555"
	testAWSCertificateARN = testAWSCAARN + "/certificate/abcdef"
)

type mockACMPCAClient struct {
	mock.Mock
}

func (m *mockACMPCAClient) IssueCertificate(
	ctx context.Context,
	params *acmpca.IssueCertificateInput,
	_ ...func(*acmpca.Options),
) (*acmpca.IssueCertificateOutput, error) {
	args := m.Called(ctx, params)
	out, _ := args.Get(0).(*acmpca.IssueCertificateOutput)

	return out, args.Error(1)
}

func (m *mockACMPCAClient) GetCertificate(
	ctx context.Context,
	params *acmpca.GetCertificateInput,
	_ ...func(*acmpca.Options),
) (*acmpca.GetCertificateOutput, error) {
	args := m.Called(ctx, params)
	out, _ := args.Get(0).(*acmpca.GetCertificateOutput)

	return out, args.Error(1)
}

func (m *mockACMPCAClient) DescribeCertificateAuthority(
	ctx context.Context,
	params *acmpca.DescribeCertificateAuthorityInput,
	_ ...func(*acmpca.Options),
) (*acmpca.DescribeCertificateAuthorityOutput, error) {
	args := m.Called(ctx, params)
	out, _ := args.Get(0).(*acmpca.DescribeCertificateAuthorityOutput)

	return out, args.Error(1)
}

func newTestAWSPrivateIssuer(client acmPCAClient) *awsPrivateIssuer {
	issuer := newAWSPrivateIssuer(&config.TLSAWSPrivateCAIssuerConfig{CertificateAuthorityARN: testAWSCAARN})
	issuer.client = client
	issuer.signingAlgorithm = types.SigningAlgorithmSha384withecdsa

	return issuer
}

func describeOutput(
	status types.CertificateAuthorityStatus,
	algorithm types.SigningAlgorithm,
) *acmpca.DescribeCertificateAuthorityOutput {
	return &acmpca.DescribeCertificateAuthorityOutput{
		CertificateAuthority: &types.CertificateAuthority{
			Status:                            status,
			CertificateAuthorityConfiguration: &types.CertificateAuthorityConfiguration{SigningAlgorithm: algorithm},
		},
	}
}

func TestNewAWSPrivateIssuer_RegionFromARN(t *testing.T) {
	issuer := newAWSPrivateIssuer(&config.TLSAWSPrivateCAIssuerConfig{CertificateAuthorityARN: testAWSCAARN})

	assert.Equal(t, "eu-west-2", issuer.region)
}

// issuedFor returns the certificate PEM the CA would issue for req.
func issuedFor(t *testing.T, ca tls.Certificate, req *certificateRequest) string {
	t.Helper()

	der, err := req.csr()
	require.NoError(t, err)

	return signTestCSR(t, ca, csrPEM(der))
}

func TestAWSPrivateIssuer_sign(t *testing.T) {
	ca := generateCA(t)
	req := newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL)

	client := &mockACMPCAClient{}
	issuer := newTestAWSPrivateIssuer(client)
	issuer.templateARN = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"

	before := time.Now()

	client.On("IssueCertificate", mock.Anything, mock.MatchedBy(func(in *acmpca.IssueCertificateInput) bool {
		return aws.ToString(in.CertificateAuthorityArn) == testAWSCAARN &&
			in.SigningAlgorithm == types.SigningAlgorithmSha384withecdsa &&
			in.Validity.Type == types.ValidityPeriodTypeAbsolute &&
			aws.ToInt64(in.Validity.Value) >= before.Add(defaultTTL).Unix() &&
			aws.ToInt64(in.Validity.Value) <= time.Now().Add(defaultTTL).Unix() &&
			aws.ToString(in.TemplateArn) == "arn:aws:acm-pca:::template/EndEntityCertificate/V1" &&
			aws.ToString(in.IdempotencyToken) != "" &&
			len(in.Csr) > 0
	})).Return(&acmpca.IssueCertificateOutput{CertificateArn: aws.String(testAWSCertificateARN)}, nil).Once()
	client.On("GetCertificate", mock.Anything, &acmpca.GetCertificateInput{
		CertificateAuthorityArn: aws.String(testAWSCAARN),
		CertificateArn:          aws.String(testAWSCertificateARN),
	}).Return(&acmpca.GetCertificateOutput{
		Certificate:      aws.String(issuedFor(t, ca, req)),
		CertificateChain: aws.String(caPEM(ca)),
	}, nil).Once()

	leaf, caChain, err := issuer.sign(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, "test.acme.int", leaf.Subject.CommonName)
	assert.Equal(t, []string{"app.acme.int"}, leaf.DNSNames)
	assert.Len(t, caChain, 1)
	client.AssertExpectations(t)
}

func TestAWSPrivateIssuer_sign_OmitsTemplateByDefault(t *testing.T) {
	ca := generateCA(t)
	req := newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL)

	client := &mockACMPCAClient{}
	issuer := newTestAWSPrivateIssuer(client)

	client.On("IssueCertificate", mock.Anything, mock.MatchedBy(func(in *acmpca.IssueCertificateInput) bool {
		return in.TemplateArn == nil
	})).Return(&acmpca.IssueCertificateOutput{CertificateArn: aws.String(testAWSCertificateARN)}, nil)
	client.On("GetCertificate", mock.Anything, mock.Anything).Return(&acmpca.GetCertificateOutput{
		Certificate: aws.String(issuedFor(t, ca, req)),
	}, nil)

	leaf, caChain, err := issuer.sign(t.Context(), req)
	require.NoError(t, err)
	assert.NotNil(t, leaf)
	assert.Empty(t, caChain)
}

func TestAWSPrivateIssuer_sign_WaitsForIssuance(t *testing.T) {
	ca := generateCA(t)
	req := newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL)

	client := &mockACMPCAClient{}
	issuer := newTestAWSPrivateIssuer(client)

	client.On("IssueCertificate", mock.Anything, mock.Anything).
		Return(&acmpca.IssueCertificateOutput{CertificateArn: aws.String(testAWSCertificateARN)}, nil)
	client.On("GetCertificate", mock.Anything, mock.Anything).
		Return(nil, &types.RequestInProgressException{}).Twice()
	client.On("GetCertificate", mock.Anything, mock.Anything).Return(&acmpca.GetCertificateOutput{
		Certificate:      aws.String(issuedFor(t, ca, req)),
		CertificateChain: aws.String(caPEM(ca)),
	}, nil).Once()

	_, _, err := issuer.sign(t.Context(), req)
	require.NoError(t, err)
	client.AssertNumberOfCalls(t, "GetCertificate", 3)
}

func TestAWSPrivateIssuer_sign_Error(t *testing.T) {
	ca := generateCA(t)
	req := newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL)

	tests := []struct {
		name        string
		issueErr    error
		getOutput   *acmpca.GetCertificateOutput
		getErr      error
		wantErr     error
		errContains string
	}{
		{
			name:        "AWS rejects the request",
			issueErr:    errors.New("AccessDeniedException: not authorized to perform acm-pca:IssueCertificate"),
			errContains: "not authorized to perform acm-pca:IssueCertificate",
		},
		{
			name:        "fetching the certificate fails",
			getErr:      errors.New("AccessDeniedException: not authorized to perform acm-pca:GetCertificate"),
			errContains: "not authorized to perform acm-pca:GetCertificate",
		},
		{
			name:      "unparseable certificate",
			getOutput: &acmpca.GetCertificateOutput{Certificate: aws.String("garbage")},
			wantErr:   errCertChainNotPEM,
		},
		{
			name:      "certificate does not match the request",
			getOutput: &acmpca.GetCertificateOutput{Certificate: aws.String(caPEM(ca))},
			wantErr:   errIssuedCertMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &mockACMPCAClient{}
			issuer := newTestAWSPrivateIssuer(client)

			if tt.issueErr != nil {
				client.On("IssueCertificate", mock.Anything, mock.Anything).Return(nil, tt.issueErr)
			} else {
				client.On("IssueCertificate", mock.Anything, mock.Anything).
					Return(&acmpca.IssueCertificateOutput{CertificateArn: aws.String(testAWSCertificateARN)}, nil)
				client.On("GetCertificate", mock.Anything, mock.Anything).Return(tt.getOutput, tt.getErr)
			}

			_, _, err := issuer.sign(t.Context(), req)
			require.Error(t, err)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			}

			if tt.errContains != "" {
				assert.ErrorContains(t, err, tt.errContains)
			}
		})
	}
}

func TestAWSPrivateIssuer_sign_ContextCanceledWhileWaiting(t *testing.T) {
	client := &mockACMPCAClient{}
	issuer := newTestAWSPrivateIssuer(client)

	client.On("IssueCertificate", mock.Anything, mock.Anything).
		Return(&acmpca.IssueCertificateOutput{CertificateArn: aws.String(testAWSCertificateARN)}, nil)
	client.On("GetCertificate", mock.Anything, mock.Anything).Return(nil, &types.RequestInProgressException{})

	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()

	_, _, err := issuer.sign(ctx, newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL))
	require.Error(t, err)
	assert.ErrorContains(t, err, "failed waiting for certificate to be issued")
}

func TestAWSPrivateIssuer_sign_NotRunning(t *testing.T) {
	issuer := newAWSPrivateIssuer(&config.TLSAWSPrivateCAIssuerConfig{CertificateAuthorityARN: testAWSCAARN})

	_, _, err := issuer.sign(
		t.Context(),
		newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL),
	)
	require.ErrorIs(t, err, errAWSIssuerNotReady)
}

func TestAWSPrivateIssuer_run(t *testing.T) {
	tests := []struct {
		name          string
		configured    string
		describe      *acmpca.DescribeCertificateAuthorityOutput
		describeErr   error
		wantAlgorithm types.SigningAlgorithm
		wantErr       error
		errContains   string
	}{
		{
			name:          "uses the certificate authority's signing algorithm",
			describe:      describeOutput(types.CertificateAuthorityStatusActive, types.SigningAlgorithmSha256withrsa),
			wantAlgorithm: types.SigningAlgorithmSha256withrsa,
		},
		{
			name:          "configured signing algorithm wins",
			configured:    "SHA512WITHECDSA",
			describe:      describeOutput(types.CertificateAuthorityStatusActive, types.SigningAlgorithmSha256withrsa),
			wantAlgorithm: types.SigningAlgorithmSha512withecdsa,
		},
		{
			name:     "certificate authority is not active",
			describe: describeOutput(types.CertificateAuthorityStatusDisabled, types.SigningAlgorithmSha256withrsa),
			wantErr:  errAWSCANotActive,
		},
		{
			name:     "certificate authority has no signing algorithm",
			describe: describeOutput(types.CertificateAuthorityStatusActive, ""),
			wantErr:  errAWSCANoAlgorithm,
		},
		{
			name: "describing the certificate authority fails",
			describeErr: errors.New(
				"AccessDeniedException: not authorized to perform acm-pca:DescribeCertificateAuthority",
			),
			errContains: "not authorized to perform acm-pca:DescribeCertificateAuthority",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &mockACMPCAClient{}
			client.On("DescribeCertificateAuthority", mock.Anything, &acmpca.DescribeCertificateAuthorityInput{
				CertificateAuthorityArn: aws.String(testAWSCAARN),
			}).Return(tt.describe, tt.describeErr)

			issuer := newAWSPrivateIssuer(&config.TLSAWSPrivateCAIssuerConfig{
				CertificateAuthorityARN: testAWSCAARN,
				SigningAlgorithm:        tt.configured,
			})
			issuer.client = client

			err := issuer.run(t.Context())

			if tt.wantErr == nil && tt.errContains == "" {
				require.NoError(t, err)
				assert.Equal(t, tt.wantAlgorithm, issuer.signingAlgorithm)

				return
			}

			require.Error(t, err)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			}

			if tt.errContains != "" {
				assert.ErrorContains(t, err, tt.errContains)
			}
		})
	}
}

func TestNewIssuer_AWSPrivateCA(t *testing.T) {
	got, err := newIssuer(config.TLSIssuerConfig{
		AWSPrivateCA: &config.TLSAWSPrivateCAIssuerConfig{CertificateAuthorityARN: testAWSCAARN},
	}, zap.NewNop())
	require.NoError(t, err)
	assert.IsType(t, &awsPrivateIssuer{}, got)
}

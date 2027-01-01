// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	"github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/smithy-go"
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
			in.ReturnValues == types.IssueCertificateReturnValueCertificate &&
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
			name: "fetching the certificate fails",
			getErr: &smithy.GenericAPIError{
				Code:    "AccessDeniedException",
				Message: "not authorized to perform acm-pca:GetCertificate",
			},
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

func TestAWSPrivateIssuer_sign_IssueCertificateHasOwnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &mockACMPCAClient{}
		issuer := newTestAWSPrivateIssuer(client)

		client.On("IssueCertificate", mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				<-args.Get(0).(context.Context).Done()
			}).
			Return(nil, context.DeadlineExceeded)

		// The caller's context has no deadline, as with a TLS handshake.
		_, _, err := issuer.sign(
			context.Background(),
			newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL),
		)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorContains(t, err, "failed to issue certificate")
	})
}

func TestRetryWhileIssuing(t *testing.T) {
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no permission"}

	tests := []struct {
		name      string
		err       error
		wantRetry bool
		wantErr   error
	}{
		{name: "issued", wantRetry: false},
		{name: "still issuing", err: &types.RequestInProgressException{}, wantRetry: true},
		{name: "permission denied keeps its detail", err: denied, wantErr: denied},
		{name: "other error", err: errors.New("boom"), wantErr: errors.New("boom")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			retry, err := retryWhileIssuing(t.Context(), nil, nil, tt.err)

			assert.Equal(t, tt.wantRetry, retry)

			if tt.wantErr == nil {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.wantErr.Error())
			}
		})
	}
}

// setStaticAWSCredentials keeps the AWS profiles and instance metadata of the machine running the
// tests out of the default configuration.
func setStaticAWSCredentials(t *testing.T) {
	t.Helper()

	emptyFile := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0o600))

	t.Setenv("AWS_CONFIG_FILE", emptyFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", emptyFile)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
}

const assumedRoleARN = "arn:aws:iam::210987654321:role/gateway-ca"

// fakeSTS stands in for AWS STS and records the role the issuer assumed.
type fakeSTS struct {
	roleARN string
}

func newFakeSTS(t *testing.T) *fakeSTS {
	t.Helper()

	fake := &fakeSTS{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "AssumeRole", r.PostForm.Get("Action"))
		fake.roleARN = r.PostForm.Get("RoleArn")

		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
			`<AssumeRoleResult><Credentials><AccessKeyId>ASIAASSUMED</AccessKeyId>` +
			`<SecretAccessKey>assumed-secret</SecretAccessKey><SessionToken>assumed-token</SessionToken>` +
			`<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
	}))
	t.Cleanup(server.Close)

	t.Setenv("AWS_ENDPOINT_URL", server.URL)

	return fake
}

func TestAWSPrivateIssuer_loadAWSConfig(t *testing.T) {
	tests := []struct {
		name           string
		assumeRoleARN  string
		wantAccessKey  string
		wantAssumedARN string
	}{
		{name: "default credential chain", wantAccessKey: "AKIDEXAMPLE"},
		{
			name:           "assumed role",
			assumeRoleARN:  assumedRoleARN,
			wantAccessKey:  "ASIAASSUMED",
			wantAssumedARN: assumedRoleARN,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setStaticAWSCredentials(t)

			fakeSTS := newFakeSTS(t)

			issuer := newAWSPrivateIssuer(&config.TLSAWSPrivateCAIssuerConfig{
				CertificateAuthorityARN: testAWSCAARN,
				AssumeRoleARN:           tt.assumeRoleARN,
			})

			awsConfig, err := issuer.loadAWSConfig(t.Context())
			require.NoError(t, err)

			// The region comes from the certificate authority's ARN.
			assert.Equal(t, "eu-west-2", awsConfig.Region)

			creds, err := awsConfig.Credentials.Retrieve(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.wantAccessKey, creds.AccessKeyID)
			assert.Equal(t, tt.wantAssumedARN, fakeSTS.roleARN)
		})
	}
}

func TestAWSPrivateIssuer_sign_UsesCertificateReturnedByIssue(t *testing.T) {
	ca := generateCA(t)
	req := newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL)

	client := &mockACMPCAClient{}
	issuer := newTestAWSPrivateIssuer(client)

	client.On("IssueCertificate", mock.Anything, mock.Anything).Return(&acmpca.IssueCertificateOutput{
		CertificateArn:   aws.String(testAWSCertificateARN),
		Certificate:      aws.String(issuedFor(t, ca, req)),
		CertificateChain: aws.String(caPEM(ca)),
	}, nil)

	leaf, caChain, err := issuer.sign(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, []string{"app.acme.int"}, leaf.DNSNames)
	assert.Len(t, caChain, 1)
	client.AssertNotCalled(t, "GetCertificate", mock.Anything, mock.Anything)
}

func TestAWSPrivateIssuer_run_HasOwnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &mockACMPCAClient{}

		issuer := newAWSPrivateIssuer(&config.TLSAWSPrivateCAIssuerConfig{CertificateAuthorityARN: testAWSCAARN})
		issuer.client = client

		client.On("DescribeCertificateAuthority", mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				<-args.Get(0).(context.Context).Done()
			}).
			Return(nil, context.DeadlineExceeded)

		// The setup context has no deadline.
		err := issuer.run(context.Background())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorContains(t, err, "failed to describe AWS Private CA certificate authority")
	})
}

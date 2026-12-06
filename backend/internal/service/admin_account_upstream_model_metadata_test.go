package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBuildAccountForCreateDropsManagedUpstreamModelMetadata(t *testing.T) {
	account, err := buildAccountForCreate(&CreateAccountInput{
		Name:     "openai",
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
	}, map[string]any{
		UpstreamModelMetadataExtraKey: map[string]any{"source": "client"},
		"custom":                      "value",
	})

	require.NoError(t, err)
	require.NotContains(t, account.Extra, UpstreamModelMetadataExtraKey)
	require.Equal(t, "value", account.Extra["custom"])
}

func TestUpdateAccountPreservesSyncedUpstreamModelMetadataOverStaleExtra(t *testing.T) {
	const accountID int64 = 810
	reasoning := true
	currentSnapshot := UpstreamModelMetadataSnapshot{
		Source: "models.dev",
		Models: map[string]UpstreamModelMetadata{
			"gpt-6.2-astra": {
				ID:                       "gpt-6.2-astra",
				Reasoning:                &reasoning,
				SupportedReasoningLevels: []string{"low", "medium", "high", "xhigh", "max"},
				InputModalities:          []string{"text", "image"},
				ContextWindow:            1_050_000,
			},
		},
	}
	repo := &upstreamBillingProbeAccountRepo{accounts: map[int64]*Account{
		accountID: {
			ID:          accountID,
			Name:        "openai",
			Platform:    PlatformOpenAI,
			Type:        AccountTypeOAuth,
			Status:      StatusActive,
			Schedulable: true,
			Credentials: map[string]any{
				"model_mapping": map[string]any{"gpt-6.2-astra": "gpt-6.2-astra"},
			},
			Extra: map[string]any{
				UpstreamModelMetadataExtraKey: currentSnapshot,
			},
		},
	}}

	updated, err := (&adminServiceImpl{accountRepo: repo}).UpdateAccount(
		context.Background(),
		accountID,
		&UpdateAccountInput{Extra: map[string]any{
			UpstreamModelMetadataExtraKey: map[string]any{
				"source": "stale-client-state",
				"models": map[string]any{},
			},
			"custom": "value",
		}},
	)

	require.NoError(t, err)
	require.Equal(t, "value", updated.Extra["custom"])
	snapshot := updated.GetUpstreamModelMetadataSnapshot()
	require.NotNil(t, snapshot)
	require.Equal(t, "models.dev", snapshot.Source)
	metadata, ok := snapshot.Models["gpt-6.2-astra"]
	require.True(t, ok)
	require.NotNil(t, metadata.Reasoning)
	require.True(t, *metadata.Reasoning)
	require.Equal(t, []string{"low", "medium", "high", "xhigh", "max"}, metadata.SupportedReasoningLevels)

	body, err := buildCodexModelsManifestForAccounts(
		PlatformOpenAI,
		[]string{"gpt-6.2-astra"},
		[]Account{*updated},
		nil,
		false,
	)
	require.NoError(t, err)
	models := decodeCodexManifestModels(t, body)
	require.Len(t, models, 1)
	require.Equal(t, "low", models[0]["default_reasoning_level"])
	require.Equal(t, []string{"low", "medium", "high", "xhigh", "max", "ultra"}, effortsFromManifestModel(t, models[0]))
}

func TestUpdateAccountExtraCannotOverwriteManagedUpstreamModelMetadata(t *testing.T) {
	const accountID int64 = 811
	repo := &upstreamBillingProbeAccountRepo{accounts: map[int64]*Account{
		accountID: {
			ID:       accountID,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Extra: map[string]any{
				UpstreamModelMetadataExtraKey: map[string]any{"source": "models.dev"},
			},
		},
	}}

	err := (&adminServiceImpl{accountRepo: repo}).UpdateAccountExtra(context.Background(), accountID, map[string]any{
		UpstreamModelMetadataExtraKey: map[string]any{"source": "client"},
		"custom":                      "value",
	})

	require.NoError(t, err)
	updated, err := repo.GetByID(context.Background(), accountID)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"source": "models.dev"}, updated.Extra[UpstreamModelMetadataExtraKey])
	require.Equal(t, "value", updated.Extra["custom"])
}

func TestBulkUpdateAccountsDropsManagedUpstreamModelMetadata(t *testing.T) {
	repo := &upstreamBillingProbeAccountRepo{}
	input := &BulkUpdateAccountsInput{
		AccountIDs: []int64{812},
		Extra: map[string]any{
			UpstreamModelMetadataExtraKey: map[string]any{"source": "client"},
			"custom":                      "value",
		},
	}

	result, err := (&adminServiceImpl{accountRepo: repo}).BulkUpdateAccounts(context.Background(), input)

	require.NoError(t, err)
	require.Equal(t, []int64{812}, result.SuccessIDs)
	require.Len(t, repo.bulkUpdates, 1)
	require.NotContains(t, repo.bulkUpdates[0].Extra, UpstreamModelMetadataExtraKey)
	require.Equal(t, "value", repo.bulkUpdates[0].Extra["custom"])
}

package db

import (
	"context"
	"slices"

	"github.com/nilgate/nilgate/internal/config"
	lockapp "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/application"
	lockinfra "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/infrastructure"
	lockpres "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/presentation"
	mgapp "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	mgdomain "github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

func runAuxiliaryLockLinter(
	ctx context.Context,
	workDir, lang string,
	cfg config.Config,
	verifyOut mgapp.VerifyGraphOutput,
	knownPartitioned map[string]bool,
	graphIncomplete bool,
) lockpres.MappedLockLinterResult {
	if graphIncomplete {
		return lockpres.MappedLockLinterResult{}
	}
	nonDrizzle := ""
	if mgdomain.IsNonDrizzleSQLProfile(verifyOut.ResolvedProfile) {
		nonDrizzle = string(verifyOut.ResolvedProfile)
	}

	targetFiles := collectLockLinterTargetFiles(verifyOut.DDLScanTargets, verifyOut.OutOfBandTargets)
	enabled := cfg.Groups.DB.Squawk.Enabled
	if (!enabled || len(targetFiles) == 0) && nonDrizzle == "" {
		return lockpres.MappedLockLinterResult{}
	}

	explicitRules := collectExplicitPolicyRules(cfg.Rules)
	adapter := lockinfra.NewFSLockLinterAdapter(workDir, "", 0)
	out := lockapp.NewRunAuxiliaryLockLinter(adapter).Execute(ctx, lockapp.RunLockLinterInput{
		Enabled:                enabled,
		TargetFiles:            targetFiles,
		ExplicitPolicyRules:    explicitRules,
		NonDrizzleProfile:      nonDrizzle,
		KnownPartitionedTables: knownPartitioned,
		OutOfBandDir:           cfg.Groups.DB.OutOfBandDir,
		FileStepTags:           buildFileStepTagMap(verifyOut.GraphResult.Ordered),
	})
	return lockpres.MapLockLinterOutput(lang, out)
}

func buildFileStepTagMap(ordered []mgdomain.MigrationArtifact) map[string]string {
	if len(ordered) == 0 {
		return nil
	}
	out := make(map[string]string, len(ordered))
	for _, art := range ordered {
		if art.SQLPath != "" && art.Tag != "" {
			out[art.SQLPath] = art.Tag
		}
	}
	return out
}

func collectLockLinterTargetFiles(ddlTargets, oobTargets []string) []string {
	out := make([]string, 0, len(ddlTargets)+len(oobTargets))
	out = append(out, ddlTargets...)
	out = append(out, oobTargets...)
	slices.Sort(out)
	return slices.Compact(out)
}

func collectExplicitPolicyRules(rules map[string]config.RulePolicy) map[string]bool {
	if len(rules) == 0 {
		return nil
	}
	out := make(map[string]bool, len(rules))
	for id, ov := range rules {
		if ov.Mode != config.ModeOff {
			out[id] = true
		}
	}
	return out
}

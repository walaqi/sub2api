package service

import "strings"

func groupCodexModelMetadata(
	platform string,
	modelID string,
	accounts []Account,
	compositeRoutes []CompositeModelRoute,
	compositeRoutesAvailable bool,
) (codexModelMetadataOverride, bool) {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		return codexModelMetadataOverride{}, false
	}
	upstreamModel := modelID
	if platform == PlatformComposite {
		var resolved bool
		platform, upstreamModel, resolved = resolveCodexCompositeModelTarget(
			modelID,
			accounts,
			compositeRoutes,
			compositeRoutesAvailable,
		)
		if !resolved {
			if codexExplicitModelTargetsConflict(accounts, modelID) {
				return codexModelMetadataOverride{
					reasoningConflict:       true,
					inputModalitiesConflict: true,
				}, true
			}
			return codexModelMetadataOverride{}, false
		}
	}
	if !isConcreteRequestPlatform(platform) {
		return codexModelMetadataOverride{}, false
	}

	explicitClaims := false
	if upstreamModel == modelID {
		for _, account := range accounts {
			if account.Platform == platform && codexExplicitModelMappingClaims(account, modelID) {
				explicitClaims = true
				break
			}
		}
	}
	publicAlias := upstreamModel != modelID
	candidates := make([]UpstreamModelMetadata, 0)
	missingMetadata := false
	for i := range accounts {
		account := &accounts[i]
		if account.Platform != platform {
			continue
		}
		var lookupModel string
		if explicitClaims {
			if !codexExplicitModelMappingClaims(*account, modelID) {
				continue
			}
			lookupModel = account.GetMappedModel(modelID)
		} else {
			if !account.IsModelSupported(upstreamModel) {
				continue
			}
			lookupModel = account.GetMappedModel(upstreamModel)
		}
		if strings.TrimSpace(lookupModel) != modelID {
			publicAlias = true
		}
		metadata, ok := account.GetUpstreamModelMetadata(lookupModel)
		if !ok {
			missingMetadata = true
			continue
		}
		candidates = append(candidates, metadata)
	}
	if len(candidates) == 0 {
		return codexModelMetadataOverride{}, false
	}
	metadata := unionUpstreamModelMetadata(modelID, candidates)
	// A missing snapshot is not evidence that the account supports image input
	// or a larger context window. Keep these fields conservative in that case.
	if missingMetadata {
		metadata.InputModalities = nil
		metadata.ContextWindow = 0
	}
	if publicAlias {
		metadata.DisplayName = modelID
		metadata.Description = configuredCodexCustomDescription
	}
	return metadata, true
}

func codexExplicitModelTargetsConflict(accounts []Account, modelID string) bool {
	targets := make(map[string]struct{})
	for i := range accounts {
		account := &accounts[i]
		mappedModel, matched := account.ResolveMappedModel(modelID)
		mappedModel = strings.TrimSpace(mappedModel)
		if !matched || mappedModel == "" {
			continue
		}
		targets[strings.TrimSpace(account.Platform)+"\x00"+mappedModel] = struct{}{}
	}
	return len(targets) > 1
}

func unionUpstreamModelMetadata(modelID string, candidates []UpstreamModelMetadata) codexModelMetadataOverride {
	result := codexModelMetadataOverride{UpstreamModelMetadata: UpstreamModelMetadata{ID: strings.TrimSpace(modelID)}}
	for _, candidate := range candidates {
		if name := strings.TrimSpace(candidate.DisplayName); name != "" &&
			(result.DisplayName == "" || name < result.DisplayName) {
			result.DisplayName = name
		}
		if description := strings.TrimSpace(candidate.Description); description != "" &&
			(result.Description == "" || description < result.Description) {
			result.Description = description
		}
	}

	var reasoningKnown, reasoningSupported bool
	levels := make(map[string]struct{})
	modalities := make(map[string]struct{})
	defaults := make(map[string]struct{})
	for _, candidate := range candidates {
		if candidate.Reasoning != nil {
			reasoningKnown = true
			if *candidate.Reasoning {
				reasoningSupported = true
			} else {
				levels["none"] = struct{}{}
			}
		}
		for _, level := range normalizeReasoningLevels(candidate.SupportedReasoningLevels) {
			levels[level] = struct{}{}
		}
		if level := normalizeReasoningLevel(candidate.DefaultReasoningLevel); level != "" {
			defaults[level] = struct{}{}
		}
		for _, modality := range normalizeCodexInputModalities(candidate.InputModalities) {
			modalities[modality] = struct{}{}
		}
		if candidate.ContextWindow > result.ContextWindow {
			result.ContextWindow = candidate.ContextWindow
		}
	}
	if reasoningKnown {
		result.Reasoning = &reasoningSupported
	}
	if reasoningSupported {
		result.SupportedReasoningLevels = orderedReasoningLevelSet(levels)
		if len(defaults) == 1 {
			for level := range defaults {
				if stringSliceContains(result.SupportedReasoningLevels, level) {
					result.DefaultReasoningLevel = level
				}
			}
		}
	} else if reasoningKnown {
		result.SupportedReasoningLevels = orderedReasoningLevelSet(levels)
	}
	for _, modality := range []string{"text", "image"} {
		if _, ok := modalities[modality]; ok {
			result.InputModalities = append(result.InputModalities, modality)
		}
	}
	return result
}

func orderedReasoningLevelSet(levels map[string]struct{}) []string {
	ordered := make([]string, 0, len(levels))
	for _, level := range []string{"none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra"} {
		if _, ok := levels[level]; ok {
			ordered = append(ordered, level)
		}
	}
	return ordered
}

func applyUpstreamModelMetadataToCodexDescriptor(
	descriptor *configuredCodexModelDescriptor,
	metadata codexModelMetadataOverride,
	effectiveModelID string,
) {
	if descriptor == nil {
		return
	}
	if strings.TrimSpace(metadata.DisplayName) != "" {
		descriptor.DisplayName = strings.TrimSpace(metadata.DisplayName)
	}
	if strings.TrimSpace(metadata.Description) != "" {
		descriptor.Description = strings.TrimSpace(metadata.Description)
	}
	if metadata.reasoningConflict {
		descriptor.DefaultReasoningLevel = nil
		descriptor.SupportedReasoningLevels = []configuredCodexReasoningLevel{}
	} else if metadata.Reasoning != nil && !*metadata.Reasoning {
		none := "none"
		descriptor.DefaultReasoningLevel = &none
		descriptor.SupportedReasoningLevels = []configuredCodexReasoningLevel{{
			Effort:      "none",
			Description: configuredCodexReasoningLevelDescription("none"),
		}}
	} else if metadata.Reasoning != nil && *metadata.Reasoning {
		levels := normalizeReasoningLevels(metadata.SupportedReasoningLevels)
		if len(levels) == 0 {
			descriptor.DefaultReasoningLevel = nil
			descriptor.SupportedReasoningLevels = []configuredCodexReasoningLevel{}
		} else {
			levels = extendCodexReasoningLevelsForModel(effectiveModelID, levels)
			defaultLevel := normalizeReasoningLevel(metadata.DefaultReasoningLevel)
			if !stringSliceContains(levels, defaultLevel) {
				if descriptor.DefaultReasoningLevel != nil {
					fallback := normalizeReasoningLevel(*descriptor.DefaultReasoningLevel)
					if fallback != "none" && stringSliceContains(levels, fallback) {
						defaultLevel = fallback
					}
				}
			}
			if !stringSliceContains(levels, defaultLevel) {
				defaultLevel = defaultReasoningLevelFromSupported(levels)
			}
			descriptor.DefaultReasoningLevel = &defaultLevel
			descriptor.SupportedReasoningLevels = make([]configuredCodexReasoningLevel, 0, len(levels))
			for _, level := range levels {
				descriptor.SupportedReasoningLevels = append(descriptor.SupportedReasoningLevels, configuredCodexReasoningLevel{
					Effort:      level,
					Description: configuredCodexReasoningLevelDescription(level),
				})
			}
		}
	}
	if metadata.inputModalitiesConflict {
		descriptor.InputModalities = []string{"text"}
	} else if modalities := normalizeCodexInputModalities(metadata.InputModalities); len(modalities) > 0 {
		descriptor.InputModalities = modalities
	}
	if metadata.ContextWindow > 0 {
		descriptor.ContextWindow = metadata.ContextWindow
		descriptor.MaxContextWindow = metadata.ContextWindow
	}
}

func extendCodexReasoningLevelsForModel(modelID string, levels []string) []string {
	if !codexSupportsUltraReasoning(modelID) ||
		!stringSliceContains(levels, "max") ||
		stringSliceContains(levels, "ultra") {
		return levels
	}
	return append(levels, "ultra")
}

func codexSupportsUltraReasoning(modelID string) bool {
	normalized := canonicalizeOpenAIModelAliasSpelling(modelID)
	if normalized == "" {
		return false
	}
	for _, prefix := range []string{"gpt-5.6-sol", "gpt-5.6-terra"} {
		if normalized == prefix || strings.HasPrefix(normalized, prefix+"-") {
			return true
		}
	}
	if !strings.HasPrefix(normalized, "gpt-6-") && !strings.HasPrefix(normalized, "gpt-6.") {
		return false
	}
	parts := strings.Split(normalized, "-")
	if len(parts) < 3 || parts[0] != "gpt" || (parts[1] != "6" && !strings.HasPrefix(parts[1], "6.")) {
		return false
	}
	switch parts[2] {
	case "astra", "sol", "terra":
		return true
	default:
		return false
	}
}

func configuredCodexReasoningLevelDescription(level string) string {
	switch level {
	case "none":
		return "Use the model's default behavior without configurable reasoning"
	case "minimal":
		return "Minimal reasoning for the fastest responses"
	case "low":
		return "Fast responses with lighter reasoning"
	case "medium":
		return "Balanced reasoning for most coding tasks"
	case "high":
		return "Greater reasoning depth for coding and agent tasks"
	case "xhigh":
		return "Extra-high reasoning depth for difficult tasks"
	case "max":
		return "Maximum reasoning depth for complex tasks"
	case "ultra":
		return "Maximum reasoning with automatic task delegation"
	default:
		return "Reasoning effort supported by the upstream model"
	}
}

func intersectOrderedStrings(left, right []string) []string {
	rightSet := make(map[string]struct{}, len(right))
	for _, value := range right {
		rightSet[value] = struct{}{}
	}
	intersection := make([]string, 0, len(left))
	for _, value := range left {
		if _, ok := rightSet[value]; ok {
			intersection = append(intersection, value)
		}
	}
	return intersection
}

func stringSliceContains(values []string, target string) bool {
	if target == "" {
		return false
	}
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

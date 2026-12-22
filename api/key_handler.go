package api

import (
	"fmt"
	"net/http"

	"github.com/xraph/forge"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/key"
	"github.com/xraph/keysmith/rotation"
)

func (a *API) createKey(ctx forge.Context, req *CreateKeyRequest) (*KeyCreateResponse, error) {
	input := &keysmith.CreateKeyInput{
		Name:        req.Name,
		Description: req.Description,
		Prefix:      req.Prefix,
		Environment: key.Environment(req.Environment),
		Scopes:      req.Scopes,
		Metadata:    req.Metadata,
		ExpiresAt:   req.ExpiresAt,
	}

	if req.PolicyID != "" {
		polID, err := id.ParsePolicyID(req.PolicyID)
		if err != nil {
			return nil, forge.BadRequest(fmt.Sprintf("invalid policy ID: %v", err))
		}
		input.PolicyID = &polID
	}

	result, err := a.eng.CreateKey(callerContext(ctx), input)
	if err != nil {
		return nil, mapStoreError(err)
	}

	resp := &KeyCreateResponse{
		Key:    toKeyResponse(result.Key),
		RawKey: result.RawKey,
	}
	return nil, ctx.JSON(http.StatusCreated, resp)
}

func (a *API) getKey(ctx forge.Context, _ *GetKeyRequest) (*KeyResponse, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	k, err := a.eng.GetKey(callerContext(ctx), keyID)
	if err != nil {
		return nil, mapStoreError(err)
	}

	return toKeyResponse(k), nil
}

func (a *API) listKeys(ctx forge.Context, req *ListKeysRequest) (*[]*KeyResponse, error) {
	filter := &key.ListFilter{
		Environment: key.Environment(req.Environment),
		State:       key.State(req.State),
		Limit:       defaultLimit(req.Limit),
		Offset:      req.Offset,
	}
	if req.PolicyID != "" {
		polID, err := id.ParsePolicyID(req.PolicyID)
		if err != nil {
			return nil, forge.BadRequest(fmt.Sprintf("invalid policy ID: %v", err))
		}
		filter.PolicyID = &polID
	}

	keys, err := a.eng.ListKeys(callerContext(ctx), filter)
	if err != nil {
		return nil, fmt.Errorf("list keys: %w", err)
	}

	return listOf(keys, toKeyResponse), nil
}

func (a *API) deleteKey(ctx forge.Context, _ *DeleteKeyRequest) (*struct{}, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	if err := a.eng.RevokeKey(callerContext(ctx), keyID, "deleted via API"); err != nil {
		return nil, mapStoreError(err)
	}

	return nil, ctx.NoContent(http.StatusNoContent)
}

func (a *API) rotateKey(ctx forge.Context, req *RotateKeyRequest) (*KeyCreateResponse, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	var opts []keysmith.RotateOption
	if req.GracePeriod != "" {
		grace, graceErr := durationParam(req.GracePeriod)
		if graceErr != nil || grace < 0 {
			return nil, forge.BadRequest("grace_period must be a duration such as 24h, 7d or 0s")
		}
		opts = append(opts, keysmith.WithGrace(grace))
	}

	result, err := a.eng.RotateKey(callerContext(ctx), keyID, rotation.Reason(req.Reason), opts...)
	if err != nil {
		return nil, mapStoreError(err)
	}

	resp := &KeyCreateResponse{
		Key:    toKeyResponse(result.Key),
		RawKey: result.RawKey,
	}
	return resp, nil
}

func (a *API) revokeKey(ctx forge.Context, req *RevokeKeyRequest) (*struct{}, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	if err := a.eng.RevokeKey(callerContext(ctx), keyID, req.Reason); err != nil {
		return nil, mapStoreError(err)
	}

	return nil, ctx.NoContent(http.StatusNoContent)
}

func (a *API) suspendKey(ctx forge.Context, _ *SuspendKeyRequest) (*struct{}, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	if err := a.eng.SuspendKey(callerContext(ctx), keyID); err != nil {
		return nil, mapStoreError(err)
	}

	return nil, ctx.NoContent(http.StatusNoContent)
}

func (a *API) reactivateKey(ctx forge.Context, _ *ReactivateKeyRequest) (*struct{}, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	if err := a.eng.ReactivateKey(callerContext(ctx), keyID); err != nil {
		return nil, mapStoreError(err)
	}

	return nil, ctx.NoContent(http.StatusNoContent)
}

package api

import (
	"fmt"

	"github.com/xraph/forge"

	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/rotation"
)

func (a *API) listRotations(ctx forge.Context, req *ListRotationsRequest) (*[]*RotationResponse, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	records, err := a.eng.ListRotations(callerContext(ctx), &rotation.ListFilter{
		KeyID:  &keyID,
		Limit:  defaultLimit(req.Limit),
		Offset: req.Offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list rotations: %w", err)
	}

	return listOf(records, toRotationResponse), nil
}

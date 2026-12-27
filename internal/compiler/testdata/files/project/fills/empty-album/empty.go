// Package emptyalbum is the fill of the command empty-album: it deletes the next clips of an album with their sounds. A
// client calls it until the answer says that no more clips are there, and then deletes the album.
package emptyalbum

import (
	"context"

	commands "example.com/shop/out/commands"
)

// most is the most clips of one call: the lock_at_most of the entity.
const most = 1000

// New gives the fill of empty-album.
func New() commands.EmptyAlbumFill { return emptyAlbum }

func emptyAlbum(ctx context.Context, request *commands.EmptyAlbumRequest, h *commands.EmptyAlbumHandle) (*commands.EmptyAlbumResponse, error) {
	if request.Most < 1 || request.Most > most {
		return nil, commands.EmptyAlbumBadCount
	}
	clips, err := commands.ClipRepository(h)
	if err != nil {
		return nil, err
	}
	deleted, more, err := clips.DeleteSome(ctx, commands.EmptyAlbumClipsOfAlbumWith(request.AlbumId), int(request.Most), nil)
	if err != nil {
		return nil, err
	}
	return &commands.EmptyAlbumResponse{Deleted: int32(deleted), More: more}, nil
}

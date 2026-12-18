//nolint:wrapcheck // We want to return the errors from k8s.io/apiserver/pkg/storage as they are.
package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kubewarden/sbomscanner/internal/storage/repository"
	"github.com/stephenafamo/bob/dialect/psql"
	"github.com/stephenafamo/bob/dialect/psql/sm"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/conversion"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/storage"
)

var _ storage.Interface = &store{}

type store struct {
	db            *pgxpool.Pool
	repository    repository.Repository
	broadcaster   *natsBroadcaster
	newFunc       func() runtime.Object
	newListFunc   func() runtime.Object
	logger        *slog.Logger
	resource      string
	clusterScoped bool
}

// Versioner returns API object versioner associated with this interface.
func (s *store) Versioner() storage.Versioner {
	return storage.APIObjectVersioner{}
}

// nextResourceVersion gets the next resource version from the database sequence.
func (s *store) nextResourceVersion(ctx context.Context, q repository.Querier) (uint64, error) {
	query, args, err := psql.Select(
		// This is fine since resourceVersionSequenceName is a constant controlled by us
		sm.Columns(psql.Raw(fmt.Sprintf("nextval('%s')", resourceVersionSequenceName))),
	).Build(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to build next resource version query: %w", err)
	}

	var rv uint64
	if err := q.QueryRow(ctx, query, args...).Scan(&rv); err != nil {
		return 0, fmt.Errorf("failed to get next resource version: %w", err)
	}
	return rv, nil
}

// lockResourceVersionShared holds the version lock of the resource in shared mode until the transaction ends.
// A write takes it before its version, so a list cannot take its version until the write commits.
func (s *store) lockResourceVersionShared(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtext($1))", s.resource); err != nil {
		return fmt.Errorf("failed to take the shared resource version lock: %w", err)
	}
	return nil
}

// listResourceVersion takes the version of a list under the exclusive version lock of the resource,
// so every write with a lower version has committed.
func (s *store) listResourceVersion(ctx context.Context) (uint64, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			s.logger.ErrorContext(ctx, "failed to rollback transaction", "error", err)
		}
	}()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", s.resource); err != nil {
		return 0, fmt.Errorf("failed to take the exclusive resource version lock: %w", err)
	}

	rv, err := s.nextResourceVersion(ctx, tx)
	if err != nil {
		return 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}
	return rv, nil
}

// GetCurrentResourceVersion gets the current resource version from the database sequence.
func (s *store) GetCurrentResourceVersion(ctx context.Context) (uint64, error) {
	// This is fine since resourceVersionSequenceName is a constant controlled by us
	query := fmt.Sprintf("SELECT last_value, is_called FROM %s", resourceVersionSequenceName)

	var rv uint64
	var isCalled bool
	if err := s.db.QueryRow(ctx, query).Scan(&rv, &isCalled); err != nil {
		return 0, fmt.Errorf("failed to get current resource version: %w", err)
	}

	// If nextval() has never been called, initialize the sequence
	// to get a valid resource version (1)
	if !isCalled {
		return s.nextResourceVersion(ctx, s.db)
	}

	return rv, nil
}

// Create adds a new object at a key unless it already exists. 'ttl' is time-to-live
// in seconds (0 means forever). If no error is returned and out is not nil, out will be
// set to the read value from database.
func (s *store) Create(ctx context.Context, key string, obj, out runtime.Object, _ uint64) error {
	s.logger.DebugContext(ctx, "Creating object", "key", key, "object", obj)

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return storage.NewInternalError(fmt.Errorf("failed to begin transaction: %w", err))
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			s.logger.ErrorContext(ctx, "failed to rollback transaction", "error", err)
		}
	}()

	if err := s.lockResourceVersionShared(ctx, tx); err != nil {
		return storage.NewInternalError(err)
	}

	rv, err := s.nextResourceVersion(ctx, tx)
	if err != nil {
		return storage.NewInternalError(err)
	}

	if err := s.Versioner().UpdateObject(obj, rv); err != nil {
		return storage.NewInternalError(err)
	}

	if err := s.repository.Create(ctx, tx, obj); err != nil {
		if errors.Is(err, repository.ErrAlreadyExists) {
			return storage.NewKeyExistsError(key, 0)
		}
		return storage.NewInternalError(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return storage.NewInternalError(err)
	}

	if err := s.broadcaster.Action(ctx, watch.Added, obj); err != nil {
		s.logger.ErrorContext(ctx, "failed to broadcast add action", "error", err)
	}

	if out != nil {
		if err := setValue(obj, out); err != nil {
			return err
		}
	}

	return nil
}

// Delete removes the specified key and returns the value that existed at that spot.
// If key didn't exist, it will return NotFound storage error.
// If 'cachedExistingObject' is non-nil, it can be used as a suggestion about the
// current version of the object to avoid read operation from storage to get it.
// However, the implementations have to retry in case suggestion is stale.
func (s *store) Delete(
	ctx context.Context, key string, out runtime.Object, preconditions *storage.Preconditions,
	validateDeletion storage.ValidateObjectFunc, _ runtime.Object, _ storage.DeleteOptions,
) error {
	s.logger.DebugContext(ctx, "Deleting object", "key", key)

	name, namespace := s.extractKeyNameAndNamespace(key)
	if name == "" {
		return storage.NewInternalError(fmt.Errorf("invalid key: %s", key))
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return storage.NewInternalError(err)
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			s.logger.ErrorContext(ctx, "failed to rollback transaction", "error", err)
		}
	}()

	obj, err := s.repository.Delete(ctx, tx, name, namespace)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return storage.NewKeyNotFoundError(key, 0)
		}
		return storage.NewInternalError(err)
	}

	if err := preconditions.Check(key, obj); err != nil {
		return err
	}

	if err := validateDeletion(ctx, obj); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return storage.NewInternalError(err)
	}

	if err := s.broadcaster.Action(ctx, watch.Deleted, obj); err != nil {
		s.logger.ErrorContext(ctx, "failed to broadcast delete action", "error", err)
	}

	if err := setValue(obj, out); err != nil {
		return err
	}

	return nil
}

// Watch begins watching the specified key. Events are decoded into API objects,
// and any items selected by the options in 'opts' are sent down to returned watch.Interface.
// resourceVersion may be used to specify what version to begin watching,
// which should be the current resourceVersion, and no longer rv+1
// (e.g. reconnecting without missing any updates).
// If resource version is "0", this interface will get current object at given key
// and send it in an "ADDED" event, before watch starts.
func (s *store) Watch(ctx context.Context, key string, opts storage.ListOptions) (watch.Interface, error) {
	s.logger.DebugContext(
		ctx,
		"Watching object",
		"key",
		key,
		"resourceVersion",
		opts.ResourceVersion,
		"progressNotify",
		opts.ProgressNotify,
		"watchList",
		opts.SendInitialEvents,
		"allowWatchBookmarks",
		opts.Predicate.AllowWatchBookmarks,
	)

	// WatchList: streaming list as watch events
	// When SendInitialEvents is true, we send all existing items as ADDED events,
	// followed by a BOOKMARK to signal initial list completion.
	if opts.SendInitialEvents != nil && *opts.SendInitialEvents && opts.Predicate.AllowWatchBookmarks {
		return s.watchList(ctx, key, opts)
	}

	if opts.ResourceVersion == "" {
		return s.broadcaster.Watch()
	}

	if opts.ResourceVersion == "0" {
		return s.broadcaster.WatchWithReplay(func() ([]watch.Event, error) {
			obj := s.newFunc()
			if err := s.Get(ctx, key, storage.GetOptions{}, obj); err != nil {
				return nil, err
			}

			return []watch.Event{{Type: watch.Added, Object: obj}}, nil
		})
	}

	requestedResourceVersion, err := s.Versioner().ParseResourceVersion(opts.ResourceVersion)
	if err != nil {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("invalid resource version: %v", err))
	}

	// Replay the objects that changed since the requested version.
	// A client that asks for initial events gets all objects.
	minResourceVersion := requestedResourceVersion
	if opts.SendInitialEvents != nil && *opts.SendInitialEvents {
		minResourceVersion = 0
	}

	return s.broadcaster.WatchWithReplay(func() ([]watch.Event, error) {
		objects, err := s.repository.ListChangedSince(ctx, s.db, s.extractKeyNamespace(key), minResourceVersion, opts.Predicate)
		if err != nil {
			return nil, storage.NewInternalError(err)
		}

		events := make([]watch.Event, 0, len(objects))
		for _, obj := range objects {
			events = append(events, watch.Event{
				Type:   watch.Added,
				Object: obj,
			})
		}

		return events, nil
	})
}

// watchList implements the WatchList (streaming list) pattern introduced in Kubernetes 1.33.
//
// Instead of returning a large list response, it streams the initial state as watch events:
//  1. All existing items are sent as synthetic ADDED events
//  2. A BOOKMARK event with the "k8s.io/initial-events-end" annotation signals completion
//  3. Real-time events from the broadcaster continue from that point
//
// This reduces memory usage on both server and client for large collections.
// See: https://kubernetes.io/blog/2025/05/09/kubernetes-v1-33-streaming-list-responses/
func (s *store) watchList(ctx context.Context, key string, opts storage.ListOptions) (watch.Interface, error) {
	listObj := s.newListFunc()
	if err := s.GetList(ctx, key, opts, listObj); err != nil {
		return nil, err
	}

	// Get RV from list metadata for the bookmark
	listMeta, err := meta.ListAccessor(listObj)
	if err != nil {
		return nil, fmt.Errorf("failed to get list accessor: %w", err)
	}

	itemsValue, err := getItems(listObj)
	if err != nil {
		return nil, err
	}

	events := make([]watch.Event, 0, itemsValue.Len()+1)
	for i := range itemsValue.Len() {
		item, ok := reflect.TypeAssert[runtime.Object](itemsValue.Index(i).Addr())
		if !ok {
			return nil, storage.NewInternalError(
				fmt.Errorf("unexpected item type: %T", itemsValue.Index(i).Addr().Interface()),
			)
		}
		events = append(events, watch.Event{
			Type:   watch.Added,
			Object: item,
		})
	}

	bookmarkObj := s.newFunc()
	rv, err := strconv.ParseUint(listMeta.GetResourceVersion(), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse resource version: %w", err)
	}
	if err := s.Versioner().UpdateObject(bookmarkObj, rv); err != nil {
		return nil, fmt.Errorf("failed to set resource version on bookmark: %w", err)
	}

	// Set the annotation that tells the client initial events are complete
	accessor, err := meta.Accessor(bookmarkObj)
	if err != nil {
		return nil, fmt.Errorf("failed to get object accessor: %w", err)
	}
	annotations := accessor.GetAnnotations()
	if annotations == nil {
		annotations = make(map[string]string)
	}
	annotations["k8s.io/initial-events-end"] = "true"
	accessor.SetAnnotations(annotations)

	events = append(events, watch.Event{
		Type:   watch.Bookmark,
		Object: bookmarkObj,
	})

	return s.broadcaster.WatchWithPrefix(events)
}

// Get unmarshals object found at key into objPtr. On a not found error, will either
// return a zero object of the requested type, or an error, depending on 'opts.ignoreNotFound'.
// Treats empty responses and nil response nodes exactly like a not found error.
// The returned contents may be delayed, but it is guaranteed that they will
// match 'opts.ResourceVersion' according 'opts.ResourceVersionMatch'.
func (s *store) Get(ctx context.Context, key string, opts storage.GetOptions, objPtr runtime.Object) error {
	s.logger.DebugContext(
		ctx,
		"Getting object",
		"key",
		key,
		"ignoreNotFound",
		opts.IgnoreNotFound,
		"resourceVersion",
		opts.ResourceVersion,
	)

	name, namespace := s.extractKeyNameAndNamespace(key)
	if name == "" {
		return storage.NewInternalError(fmt.Errorf("invalid key: %s", key))
	}

	if err := runtime.SetZeroValue(objPtr); err != nil {
		return storage.NewInternalError(fmt.Errorf("unable to set objPtr zero value: %w", err))
	}

	obj, err := s.repository.Get(ctx, s.db, name, namespace)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			if opts.IgnoreNotFound {
				return nil
			}

			return storage.NewKeyNotFoundError(key, 0)
		}

		return storage.NewInternalError(err)
	}

	if err := setValue(obj, objPtr); err != nil {
		return err
	}

	return nil
}

// GetList unmarshalls objects found at key into a *List api object (an object
// that satisfies runtime.IsList definition).
//
// The list always holds the current state, and it always gets a new resource version.
// A requested resource version is a lower bound for the version of the list, not a filter on the items.
// If the requested resource version is higher than the version of the list,
// GetList returns a "Too large resource version" error.
// GetList takes the version of the list before it reads the objects,
// after every write that already holds a version has committed.
// For this reason every write with a lower version is in the list,
// and an object in the list can still have a higher version than the list.
//
// The storage keeps no history.
// For this reason 'opts.ResourceVersionMatch' has no effect,
// and a request with the match 'Exact' also returns the current state.
func (s *store) GetList(ctx context.Context, key string, opts storage.ListOptions, listObj runtime.Object) error {
	s.logger.DebugContext(ctx, "Getting list",
		"key", key,
		"resourceVersion", opts.ResourceVersion,
		"labelSelector", opts.Predicate.Label.String(),
		"fieldSelector", opts.Predicate.Field.String(),
		"limit", opts.Predicate.Limit,
		"continue", opts.Predicate.Continue,
	)

	// The parsed version is 0 for an empty resource version and for "0".
	requestedResourceVersion, err := s.Versioner().ParseResourceVersion(opts.ResourceVersion)
	if err != nil {
		return apierrors.NewBadRequest(fmt.Sprintf("invalid resource version: %v", err))
	}

	// The list takes its version after every write that holds a version has committed, and before it reads.
	// So a write with a lower version is in the read,
	// and a watch from the list version replays a write with a higher version.
	listResourceVersion, err := s.listResourceVersion(ctx)
	if err != nil {
		return storage.NewInternalError(err)
	}

	// The storage cannot serve a version that it did not issue yet.
	if requestedResourceVersion > listResourceVersion {
		return storage.NewTooLargeResourceVersionError(requestedResourceVersion, listResourceVersion, 0)
	}

	namespace := s.extractKeyNamespace(key)
	items, continueToken, err := s.repository.List(ctx, s.db, namespace, opts)
	if err != nil {
		return storage.NewInternalError(err)
	}

	itemsValue, err := getItems(listObj)
	if err != nil {
		return err
	}

	for _, item := range items {
		itemsValue.Set(reflect.Append(itemsValue, reflect.ValueOf(item).Elem()))
	}

	if err := s.Versioner().UpdateList(listObj, listResourceVersion, continueToken, nil); err != nil {
		return storage.NewInternalError(err)
	}

	return nil
}

// GuaranteedUpdate keeps calling 'tryUpdate()' to update key 'key' (of type 'destination')
// retrying the update until success if there is index conflict.
// Note that object passed to tryUpdate may change across invocations of tryUpdate() if
// other writers are simultaneously updating it, so tryUpdate() needs to take into account
// the current contents of the object when deciding how the update object should look.
// If the key doesn't exist, it will return NotFound storage error if ignoreNotFound=false
// else `destination` will be set to the zero value of it's type.
// If the eventual successful invocation of `tryUpdate` returns an output with the same serialized
// contents as the input, it won't perform any update, but instead set `destination` to an object with those
// contents.
// If 'cachedExistingObject' is non-nil, it can be used as a suggestion about the
// current version of the object to avoid read operation from storage to get it.
// However, the implementations have to retry in case suggestion is stale.
//
// Example:
//
// s := /* implementation of Interface */
// err := s.GuaranteedUpdate(
//
//	 "myKey", &MyType{}, true, preconditions,
//	 func(input runtime.Object, res ResponseMeta) (runtime.Object, *uint64, error) {
//	   // Before each invocation of the user defined function, "input" is reset to
//	   // current contents for "myKey" in database.
//	   curr := input.(*MyType)  // Guaranteed to succeed.
//
//	   // Make the modification
//	   curr.Counter++
//
//	   // Return the modified object - return an error to stop iterating. Return
//	   // a uint64 to alter the TTL on the object, or nil to keep it the same value.
//	   return cur, nil, nil
//	}, cachedExistingObject
//
// )
//
//nolint:gocognit // This functions can't be easily split into smaller parts.
func (s *store) GuaranteedUpdate(
	ctx context.Context,
	key string,
	destination runtime.Object,
	ignoreNotFound bool,
	preconditions *storage.Preconditions,
	tryUpdate storage.UpdateFunc,
	_ runtime.Object,
) error {
	s.logger.DebugContext(ctx, "Guaranteed update", "key", key)

	name, namespace := s.extractKeyNameAndNamespace(key)
	if name == "" {
		return storage.NewInternalError(fmt.Errorf("invalid key: %s", key))
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return storage.NewInternalError(err)
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			s.logger.ErrorContext(ctx, "failed to rollback transaction", "error", err)
		}
	}()

	for {
		if err := runtime.SetZeroValue(destination); err != nil {
			return storage.NewInternalError(fmt.Errorf("unable to set destination to zero value: %w", err))
		}

		obj, err := s.repository.Get(ctx, tx, name, namespace)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				if !ignoreNotFound {
					return storage.NewKeyNotFoundError(key, 0)
				}
				return nil
			}
			return storage.NewInternalError(err)
		}

		if err := preconditions.Check(key, obj); err != nil {
			return err
		}

		updatedObj, _, err := tryUpdate(obj, storage.ResponseMeta{})
		if err != nil {
			if apierrors.IsConflict(err) && strings.Contains(err.Error(), registry.OptimisticLockErrorMsg) {
				s.logger.DebugContext(ctx, "Optimistic lock conflict", "key", key, "error", err)

				// retry update on optimistic lock conflict
				continue
			}
			return err
		}

		if err := s.lockResourceVersionShared(ctx, tx); err != nil {
			return storage.NewInternalError(err)
		}

		rv, err := s.nextResourceVersion(ctx, tx)
		if err != nil {
			return storage.NewInternalError(err)
		}

		if err := s.Versioner().UpdateObject(updatedObj, rv); err != nil {
			return storage.NewInternalError(err)
		}

		if err := s.repository.Update(ctx, tx, name, namespace, updatedObj); err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return storage.NewKeyNotFoundError(key, 0)
			}
			return storage.NewInternalError(err)
		}

		if err := tx.Commit(ctx); err != nil {
			return storage.NewInternalError(err)
		}

		if err := s.broadcaster.Action(ctx, watch.Modified, updatedObj); err != nil {
			s.logger.ErrorContext(ctx, "failed to broadcast modified action", "error", err)
		}

		if err := setValue(updatedObj, destination); err != nil {
			return err
		}

		break
	}

	return nil
}

// Count returns number of different entries under the key (generally being path prefix).
func (s *store) Count(key string) (int64, error) {
	s.logger.Debug("Counting objects", "key", key)

	namespace := s.extractKeyNamespace(key)

	count, err := s.repository.Count(context.Background(), s.db, namespace)
	if err != nil {
		return 0, storage.NewInternalError(err)
	}

	return count, nil
}

// Stats returns storage stats.
//
// TODO: this is a dummy implementation to satisfy the storage.Interface.
func (s *store) Stats(_ context.Context) (storage.Stats, error) {
	return storage.Stats{}, nil
}

// ReadinessCheck checks if the storage is ready for accepting requests.
func (s *store) ReadinessCheck() error {
	return nil
}

// CompactRevision returns latest observed revision that was compacted.
// Without ListFromCacheSnapshot enabled only locally executed compaction will be observed.
// Returns 0 if no compaction was yet observed.
func (s *store) CompactRevision() int64 {
	// Return 0, as we don't have compaction in SQL storage.
	return 0
}

// SetKeysFunc allows to override the function used to get keys from storage.
// This allows to replace default function that fetches keys from storage with one using cache.
func (s *store) SetKeysFunc(_ storage.KeysFunc) {
	// No-op, we don't have a cache implementation.
}

// RequestWatchProgress requests the a watch stream progress status be sent in the
// watch response stream as soon as possible.
// Used for monitor watch progress even if watching resources with no changes.
//
// If watch is lagging, progress status might:
// * be pointing to stale resource version. Use etcd KV request to get linearizable resource version.
// * not be delivered at all. It's recommended to poll request progress periodically.
//
// Note: Only watches with matching context grpc metadata will be notified.
// https://github.com/kubernetes/kubernetes/blob/9325a57125e8502941d1b0c7379c4bb80a678d5c/vendor/go.etcd.io/etcd/client/v3/watch.go#L1037-L1042
//
// TODO: Remove when storage.Interface will be separate from etc3.store.
//
// Deprecated: Added temporarily to simplify exposing RequestProgress for watch cache.
func (s *store) RequestWatchProgress(_ context.Context) error {
	// As this is a deprecated method, we are not implementing it.
	return nil
}

// EnableResourceSizeEstimation enables estimating resource size by providing a function to get keys from storage.
// This is a no-op implementation as resource size estimation is not critical for this PostgreSQL-based storage.
func (s *store) EnableResourceSizeEstimation(_ storage.KeysFunc) error {
	// No-op implementation - resource size estimation is not implemented for this storage backend
	return nil
}

// extractKeyNameAndNamespace extracts the name and namespace from the key,
// handling both namespaced and cluster-scoped key formats.
//
// Namespaced key format: /storage.sbomscanner.kubewarden.io/<resource>/<namespace>/<name>
// Cluster-scoped key format: /storage.sbomscanner.kubewarden.io/<resource>/<name>
func (s *store) extractKeyNameAndNamespace(key string) (string, string) {
	key = strings.TrimPrefix(key, "/")
	parts := strings.Split(key, "/")

	if s.clusterScoped {
		if len(parts) == 3 {
			return parts[2], ""
		}
		return "", ""
	}

	if len(parts) == 4 {
		return parts[3], parts[2]
	}
	return "", ""
}

// extractKeyNamespace extracts the namespace from the key.
// For cluster-scoped resources, always returns empty string.
//
// Namespaced key format: /storage.sbomscanner.kubewarden.io/<resource>/<namespace>
// Cluster-scoped key format: /storage.sbomscanner.kubewarden.io/<resource>
func (s *store) extractKeyNamespace(key string) string {
	if s.clusterScoped {
		return ""
	}

	key = strings.TrimPrefix(key, "/")
	parts := strings.Split(key, "/")
	if len(parts) == 3 {
		return parts[2]
	}

	return ""
}

// setValue sets the value of 'dest' to the value of 'source' after converting them to pointers.
func setValue(source, dest runtime.Object) error {
	destValue, err := conversion.EnforcePtr(dest)
	if err != nil {
		return storage.NewInternalError(fmt.Errorf("unable to convert destination object to pointer: %w", err))
	}

	sourceValue, err := conversion.EnforcePtr(source)
	if err != nil {
		return storage.NewInternalError(fmt.Errorf("unable to convert source object to pointer: %w", err))
	}

	destValue.Set(sourceValue)
	return nil
}

// getItems retrieves the items slice pointer from the provided ObjectList.
func getItems(listObj runtime.Object) (reflect.Value, error) {
	// Access the items field of the list object using reflection
	itemsPtr, err := meta.GetItemsPtr(listObj)
	if err != nil {
		return reflect.Value{}, storage.NewInternalError(fmt.Errorf("unable to get items pointer: %w", err))
	}

	itemsValue, err := conversion.EnforcePtr(itemsPtr)
	if err != nil || itemsValue.Kind() != reflect.Slice {
		return reflect.Value{}, storage.NewInternalError(fmt.Errorf("need pointer to slice: %w", err))
	}

	return itemsValue, nil
}

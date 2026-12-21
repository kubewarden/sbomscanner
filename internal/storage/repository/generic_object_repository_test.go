package repository

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/suite"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/storage"

	storagev1alpha1 "github.com/kubewarden/sbomscanner/api/storage/v1alpha1"
)

type genericObjectRepositoryTestSuite struct {
	suite.Suite

	pgContainer *postgres.PostgresContainer
	db          *pgxpool.Pool
	repo        *GenericObjectRepository
}

func TestGenericObjectRepositoryTestSuite(t *testing.T) {
	suite.Run(t, &genericObjectRepositoryTestSuite{})
}

func (suite *genericObjectRepositoryTestSuite) SetupSuite() {
	ctx := context.Background()

	pgContainer, err := postgres.Run(ctx,
		"postgres:16-alpine",
		postgres.WithDatabase("testdb"),
		postgres.WithUsername("testuser"),
		postgres.WithPassword("testpassword"),
		postgres.BasicWaitStrategies(),
	)
	suite.Require().NoError(err, "failed to start postgres container")
	suite.pgContainer = pgContainer

	connStr, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	suite.Require().NoError(err, "failed to get connection string")

	db, err := pgxpool.New(ctx, connStr)
	suite.Require().NoError(err, "failed to create connection pool")
	suite.db = db

	_, err = suite.db.Exec(ctx, `
		CREATE TABLE generic_objects (
			id BIGSERIAL PRIMARY KEY,
			name TEXT NOT NULL,
			namespace TEXT NOT NULL,
			object JSONB NOT NULL,
			UNIQUE (name, namespace)
		);
	`)
	suite.Require().NoError(err)

	suite.repo = NewGenericObjectRepository("generic_objects", func() runtime.Object {
		return &storagev1alpha1.SBOM{}
	})
}

func (suite *genericObjectRepositoryTestSuite) TearDownSuite() {
	if suite.db != nil {
		suite.db.Close()
	}

	if suite.pgContainer != nil {
		err := suite.pgContainer.Terminate(context.Background())
		suite.Require().NoError(err, "failed to terminate postgres container")
	}
}

func (suite *genericObjectRepositoryTestSuite) SetupTest() {
	_, err := suite.db.Exec(context.Background(), "TRUNCATE TABLE generic_objects")
	suite.Require().NoError(err)
}

func (suite *genericObjectRepositoryTestSuite) TestCreate() {
	ctx := context.Background()

	sbom := testSBOMFactory("create-test", "default", "sha256:create-test")

	err := suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().NoError(err)

	// Verify it was created
	got, err := suite.repo.Get(ctx, suite.db, "create-test", "default")
	suite.Require().NoError(err)
	suite.Equal("create-test", got.(metav1.Object).GetName())

	// Duplicate should fail
	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().ErrorIs(err, ErrAlreadyExists)
}

func (suite *genericObjectRepositoryTestSuite) TestGet() {
	ctx := context.Background()

	_, err := suite.repo.Get(ctx, suite.db, "get-notfound", "default")
	suite.Require().ErrorIs(err, ErrNotFound)

	sbom := testSBOMFactory("get-test", "default", "sha256:get-test")
	sbom.Labels = map[string]string{"app": "test"}

	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().NoError(err)

	got, err := suite.repo.Get(ctx, suite.db, "get-test", "default")
	suite.Require().NoError(err)

	gotSBOM := got.(*storagev1alpha1.SBOM)
	suite.Equal("get-test", gotSBOM.Name)
	suite.Equal("default", gotSBOM.Namespace)
	suite.Equal(map[string]string{"app": "test"}, gotSBOM.Labels)
}

func (suite *genericObjectRepositoryTestSuite) TestUpdate() {
	ctx := context.Background()

	// Update not found
	sbom := testSBOMFactory("update-notfound", "default", "sha256:update-notfound")
	err := suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Update(ctx, tx, "update-notfound", "default", sbom)
	})
	suite.Require().ErrorIs(err, ErrNotFound)

	// Create, update, verify
	sbom = testSBOMFactory("update-test", "default", "sha256:update-test")
	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().NoError(err)

	sbom.Labels = map[string]string{"updated": "true"}
	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Update(ctx, tx, "update-test", "default", sbom)
	})
	suite.Require().NoError(err)

	got, err := suite.repo.Get(ctx, suite.db, "update-test", "default")
	suite.Require().NoError(err)
	suite.Equal(map[string]string{"updated": "true"}, got.(metav1.Object).GetLabels())
}

func (suite *genericObjectRepositoryTestSuite) TestDelete() {
	ctx := context.Background()

	_, err := suite.withTxReturn(ctx, func(tx pgx.Tx) (runtime.Object, error) {
		return suite.repo.Delete(ctx, tx, "delete-notfound", "default")
	})
	suite.Require().ErrorIs(err, ErrNotFound)

	sbom := testSBOMFactory("delete-test", "default", "sha256:delete-test")
	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().NoError(err)

	deleted, err := suite.withTxReturn(ctx, func(tx pgx.Tx) (runtime.Object, error) {
		return suite.repo.Delete(ctx, tx, "delete-test", "default")
	})
	suite.Require().NoError(err)
	suite.Equal("delete-test", deleted.(metav1.Object).GetName())

	_, err = suite.repo.Get(ctx, suite.db, "delete-test", "default")
	suite.Require().ErrorIs(err, ErrNotFound)
}

func (suite *genericObjectRepositoryTestSuite) TestList() {
	ctx := context.Background()

	// Create test data
	sbom1 := testSBOMFactory("list-test1", "default", "sha256:list-test1")
	sbom1.Labels = map[string]string{"env": "prod"}

	sbom2 := testSBOMFactory("list-test2", "default", "sha256:list-test2")
	sbom2.Labels = map[string]string{"env": "dev"}

	sbom3 := testSBOMFactory("list-test3", "other", "sha256:list-test3")

	for _, sbom := range []*storagev1alpha1.SBOM{sbom1, sbom2, sbom3} {
		err := suite.withTx(ctx, func(tx pgx.Tx) error {
			return suite.repo.Create(ctx, tx, sbom)
		})
		suite.Require().NoError(err)
	}

	// List by namespace
	items, continueToken, err := suite.repo.List(ctx, suite.db, "default", storage.ListOptions{})
	suite.Require().NoError(err)
	suite.Len(items, 2)
	suite.Empty(continueToken)

	// List all namespaces
	items, _, err = suite.repo.List(ctx, suite.db, "", storage.ListOptions{})
	suite.Require().NoError(err)
	suite.Len(items, 3)

	// List with label selector
	labelSelector, err := labels.Parse("env=prod")
	suite.Require().NoError(err)

	items, _, err = suite.repo.List(ctx, suite.db, "default", storage.ListOptions{
		Predicate: storage.SelectionPredicate{
			Label: labelSelector,
		},
	})
	suite.Require().NoError(err)
	suite.Len(items, 1)
	suite.Equal("list-test1", items[0].(metav1.Object).GetName())

	// List with field selector
	items, _, err = suite.repo.List(ctx, suite.db, "default", storage.ListOptions{
		Predicate: storage.SelectionPredicate{
			Field: fields.ParseSelectorOrDie("metadata.name=list-test1"),
		},
	})
	suite.Require().NoError(err)
	suite.Len(items, 1)
	suite.Equal("list-test1", items[0].(metav1.Object).GetName())

	// List with pagination
	items, continueToken, err = suite.repo.List(ctx, suite.db, "", storage.ListOptions{
		Predicate: storage.SelectionPredicate{
			Limit: 2,
		},
	})
	suite.Require().NoError(err)
	suite.Len(items, 2)
	suite.NotEmpty(continueToken)

	items, continueToken, err = suite.repo.List(ctx, suite.db, "", storage.ListOptions{
		Predicate: storage.SelectionPredicate{
			Limit:    2,
			Continue: continueToken,
		},
	})
	suite.Require().NoError(err)
	suite.Len(items, 1)
	suite.Empty(continueToken)
}

func (suite *genericObjectRepositoryTestSuite) TestListChangedSince() {
	ctx := context.Background()

	sbom1 := testSBOMFactory("changed-since-test1", "default", "sha256:changed-since-test1")
	sbom1.ResourceVersion = "1"

	sbom2 := testSBOMFactory("changed-since-test2", "default", "sha256:changed-since-test2")
	sbom2.ResourceVersion = "2"
	sbom2.Labels = map[string]string{"env": "prod"}

	sbom3 := testSBOMFactory("changed-since-test3", "other", "sha256:changed-since-test3")
	sbom3.ResourceVersion = "3"

	for _, sbom := range []*storagev1alpha1.SBOM{sbom1, sbom2, sbom3} {
		err := suite.withTx(ctx, func(tx pgx.Tx) error {
			return suite.repo.Create(ctx, tx, sbom)
		})
		suite.Require().NoError(err)
	}

	labelSelector, err := labels.Parse("env=prod")
	suite.Require().NoError(err)

	tests := []struct {
		name               string
		namespace          string
		minResourceVersion uint64
		predicate          storage.SelectionPredicate
		expectedNames      []string
	}{
		{
			name:               "namespace and minimum resource version",
			namespace:          "default",
			minResourceVersion: 2,
			expectedNames:      []string{"changed-since-test2"},
		},
		{
			name:               "all namespaces and minimum resource version",
			minResourceVersion: 2,
			expectedNames:      []string{"changed-since-test2", "changed-since-test3"},
		},
		{
			name:               "label selector",
			minResourceVersion: 2,
			predicate:          storage.SelectionPredicate{Label: labelSelector},
			expectedNames:      []string{"changed-since-test2"},
		},
		{
			name:               "field selector",
			minResourceVersion: 2,
			predicate: storage.SelectionPredicate{
				Field: fields.ParseSelectorOrDie("metadata.name=changed-since-test3"),
			},
			expectedNames: []string{"changed-since-test3"},
		},
		{
			name:               "minimum resource version higher than all objects",
			minResourceVersion: 4,
			expectedNames:      []string{},
		},
		{
			name:               "minimum resource version 0 selects all objects",
			minResourceVersion: 0,
			expectedNames:      []string{"changed-since-test1", "changed-since-test2", "changed-since-test3"},
		},
	}

	for _, test := range tests {
		suite.Run(test.name, func() {
			items, err := suite.repo.ListChangedSince(ctx, suite.db, test.namespace, test.minResourceVersion, test.predicate)
			suite.Require().NoError(err)

			names := make([]string, 0, len(items))
			for _, item := range items {
				names = append(names, item.(metav1.Object).GetName())
			}
			suite.Equal(test.expectedNames, names)
		})
	}
}

func (suite *genericObjectRepositoryTestSuite) TestCount() {
	ctx := context.Background()

	for i := 1; i <= 3; i++ {
		sbom := testSBOMFactory(fmt.Sprintf("count-test%d", i), "default", fmt.Sprintf("sha256:count-test%d", i))
		err := suite.withTx(ctx, func(tx pgx.Tx) error {
			return suite.repo.Create(ctx, tx, sbom)
		})
		suite.Require().NoError(err)
	}

	sbom := testSBOMFactory("count-other", "other", "sha256:count-other")
	err := suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().NoError(err)

	// Count by namespace
	count, err := suite.repo.Count(ctx, suite.db, "default")
	suite.Require().NoError(err)
	suite.Equal(int64(3), count)

	// Count all
	count, err = suite.repo.Count(ctx, suite.db, "")
	suite.Require().NoError(err)
	suite.Equal(int64(4), count)
}

// TestClusterScopedUsage tests cluster-scoped objects, where namespace is empty.
func (suite *genericObjectRepositoryTestSuite) TestClusterScopedUsage() {
	ctx := context.Background()

	// Create with empty namespace
	sbom := testSBOMFactory("cluster-scoped", "", "sha256:cluster-scoped")
	sbom.Labels = map[string]string{"scope": "cluster"}

	err := suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().NoError(err)

	// Duplicate insert with the same (name, "") must return ErrAlreadyExists.
	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Create(ctx, tx, sbom)
	})
	suite.Require().ErrorIs(err, ErrAlreadyExists)

	// Get with empty namespace round-trips
	got, err := suite.repo.Get(ctx, suite.db, "cluster-scoped", "")
	suite.Require().NoError(err)
	gotSBOM := got.(*storagev1alpha1.SBOM)
	suite.Equal("cluster-scoped", gotSBOM.Name)
	suite.Empty(gotSBOM.Namespace)
	suite.Equal(map[string]string{"scope": "cluster"}, gotSBOM.Labels)

	// Update with empty namespace
	sbom.Labels = map[string]string{"scope": "cluster", "updated": "true"}
	err = suite.withTx(ctx, func(tx pgx.Tx) error {
		return suite.repo.Update(ctx, tx, "cluster-scoped", "", sbom)
	})
	suite.Require().NoError(err)

	got, err = suite.repo.Get(ctx, suite.db, "cluster-scoped", "")
	suite.Require().NoError(err)
	suite.Equal(
		map[string]string{"scope": "cluster", "updated": "true"},
		got.(metav1.Object).GetLabels(),
	)

	// Delete with empty namespace
	deleted, err := suite.withTxReturn(ctx, func(tx pgx.Tx) (runtime.Object, error) {
		return suite.repo.Delete(ctx, tx, "cluster-scoped", "")
	})
	suite.Require().NoError(err)
	suite.Equal("cluster-scoped", deleted.(metav1.Object).GetName())

	_, err = suite.repo.Get(ctx, suite.db, "cluster-scoped", "")
	suite.Require().ErrorIs(err, ErrNotFound)
}

func (suite *genericObjectRepositoryTestSuite) withTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := suite.db.Begin(ctx)
	if err != nil {
		return err
	}

	if err := fn(tx); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}

	return tx.Commit(ctx)
}

func (suite *genericObjectRepositoryTestSuite) withTxReturn(ctx context.Context, fn func(tx pgx.Tx) (runtime.Object, error)) (runtime.Object, error) {
	tx, err := suite.db.Begin(ctx)
	if err != nil {
		return nil, err
	}

	obj, err := fn(tx)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}

	return obj, tx.Commit(ctx)
}

func testSBOMFactory(name, namespace, digest string) *storagev1alpha1.SBOM {
	return &storagev1alpha1.SBOM{
		Name:      name,
		Namespace: namespace,
		ImageMetadata: storagev1alpha1.ImageMetadata{
			Registry:    "test-registry",
			RegistryURI: "registry-1.docker.io:5000",
			Repository:  "kubewarden/" + name,
			Tag:         "v1.0.0",
			Platform:    "linux/amd64",
			Digest:      digest,
		},
		SPDX: runtime.RawExtension{Raw: []byte(`{"test": true}`)},
	}
}

const {
  graphql,
  GraphQLSchema,
  GraphQLObjectType,
  GraphQLString,
  GraphQLID,
  GraphQLList,
} = require('graphql');
const { db } = require('./db');

const DocumentType = new GraphQLObjectType({
  name: 'Document',
  fields: {
    id: { type: GraphQLID },
    title: { type: GraphQLString },
    body: { type: GraphQLString },
  },
});

const UserType = new GraphQLObjectType({
  name: 'User',
  fields: () => ({
    id: { type: GraphQLID },
    email: { type: GraphQLString },
    name: { type: GraphQLString },
    role: { type: GraphQLString },
    workspace: {
      type: WorkspaceType,
      resolve: (user) => db.prepare('SELECT * FROM workspaces WHERE owner_id = ? LIMIT 1').get(user.id) || null,
    },
  }),
});

const WorkspaceType = new GraphQLObjectType({
  name: 'Workspace',
  fields: () => ({
    id: { type: GraphQLID },
    name: { type: GraphQLString },
    owner: {
      type: UserType,
      resolve: (ws) => db.prepare('SELECT * FROM users WHERE id = ?').get(ws.owner_id) || null,
    },
    documents: {
      type: new GraphQLList(DocumentType),
      resolve: (ws) => db.prepare('SELECT * FROM documents WHERE workspace_id = ?').all(ws.id),
    },
  }),
});

const QueryType = new GraphQLObjectType({
  name: 'Query',
  fields: {
    me: {
      type: UserType,
      resolve: (_, args, ctx) => db.prepare('SELECT * FROM users WHERE id = ?').get(ctx.user.id),
    },
    user: {
      type: UserType,
      args: { id: { type: GraphQLID } },
      resolve: (_, args) => db.prepare('SELECT * FROM users WHERE id = ?').get(Number(args.id)) || null,
    },
    workspace: {
      type: WorkspaceType,
      args: { id: { type: GraphQLID } },
      resolve: (_, args, ctx) => {
        const ws = db.prepare('SELECT * FROM workspaces WHERE id = ?').get(Number(args.id));
        if (!ws) return null;
        if (ctx.user.role !== 'admin' && ws.owner_id !== ctx.user.id) return null;
        return ws;
      },
    },
  },
});

const schema = new GraphQLSchema({ query: QueryType });

function executeGraphql(source, variables, user) {
  return graphql({ schema, source, variableValues: variables, contextValue: { user } });
}

module.exports = { executeGraphql };
